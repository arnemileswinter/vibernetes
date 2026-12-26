//! The control loops of the cluster: the controllers and the scheduler. They run only
//! while this server leads, and keep nothing between terms: all they know is derived from
//! the API again when a term starts.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{error, info, warn};
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, WatchOptions,
    WatchStream, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope, parse_api_version};
use v8s_api::selector::labels::Selector;
use v8s_api::status::Status;
use v8s_api::time::Time;
use v8s_apiserver::aggregator::Aggregator;
use v8s_apiserver::aggregator::discovery::RemoteVersion;
use v8s_apiserver::aggregator::proxy::Route;
use v8s_apiserver::health::StartHook;
use v8s_apiserver::inprocess::InProcess;
use v8s_apiserver::pki::Pki;
use v8s_apiserver::registry::{Catalog, ClaimFinding, Registry};
use v8s_apiserver::resource_metrics::{ExtensionApis, ResourceMetrics};
use v8s_client::{Config as ClientConfig, Credentials, HttpClient, Server, Token};
use v8s_controllers::cidr::Cidr;
use v8s_controllers::clusterroleaggregation::ClusterRoleAggregationController;
use v8s_controllers::devicetainteviction::DeviceTaintEvictionController;
use v8s_controllers::discovery::{
    ApiResource, Discovered, Discovery, DiscoveryFailure, Undiscovered, Verbs,
};
use v8s_controllers::disruption::{ScaleTarget, ScaleTargets};
use v8s_controllers::endpoints::EndpointsController;
use v8s_controllers::endpointslice::{AddressType, EndpointSliceController, ServiceSelectors};
use v8s_controllers::endpointslice_mirroring::EndpointSliceMirroringController;
use v8s_controllers::framework::{
    Accounts, Context, Informers, Purpose, Reconciler, Shutdown, SystemClock, run_workers,
};
use v8s_controllers::garbagecollector::GarbageCollector;
use v8s_controllers::hpa::{
    self, AggregatedApi, ContainerMetrics, HorizontalPodAutoscalerController, HpaConfig,
};
use v8s_controllers::namespace::NamespaceController;
use v8s_controllers::nodeipam::{IpamError, NodeIpamConfig, NodeIpamController};
use v8s_controllers::nodelifecycle::{NodeLifecycleConfig, NodeLifecycleController};
use v8s_controllers::nodettl::NodeTtlController;
use v8s_controllers::podgc::{PodGcConfig, PodGcController};
use v8s_controllers::resourceclaim::ResourceClaimController;
use v8s_controllers::resourcequota::ResourceQuotaController;
use v8s_controllers::root_ca_publisher::RootCaPublisher;
use v8s_controllers::serviceaccount::ServiceAccountController;
use v8s_controllers::serviceaccount_token::{
    LegacyTokenClaims, ServiceAccountTokenController, TokenSignError, TokenSigner,
};
use v8s_controllers::servicecidr::ServiceCidrController;
use v8s_controllers::serviceclaims::{
    Claim, Finding, Repaired, ServiceClaims, ServiceClaimsController,
};
use v8s_controllers::storage;
use v8s_controllers::storageversionmigration::StorageVersionMigrationController;
use v8s_controllers::tainteviction::TaintEvictionController;
use v8s_controllers::ttlafterfinished::TtlAfterFinishedController;
use v8s_controllers::validatingadmissionpolicy_status::{
    ExpressionWarning, TypeChecker, ValidatingAdmissionPolicyStatusController,
};
use v8s_controllers::workloads;
use v8s_crypto::cert::{TrustBundle, Validity};
use vibernetes::renewal;
use vibernetes::supervise::{self, Ended};

use crate::Error;
use crate::{certificates, manifests};

/// Keys of one controller worked on at a time.
const WORKERS: usize = 5;
/// Prefix lengths of the pod subnet of a node, as upstream.
const NODE_MASK_IPV4: u8 = 24;
const NODE_MASK_IPV6: u8 = 64;
pub const SERVICE_PORT: u16 = 443;
/// The identity the autoscaler reads custom and external metrics as, as upstream.
const HPA_USER: &str = "system:serviceaccount:kube-system:horizontal-pod-autoscaler";

/// The user the controller manager itself is: its informers, its events, the tokens
/// controller, and the requests for the tokens of its controllers.
const CONTROLLER_MANAGER: &str = "system:kube-controller-manager";
const SCHEDULER: &str = "system:kube-scheduler";
/// Where the service accounts of the controllers live.
const ACCOUNT_NAMESPACE: &str = "kube-system";
const SERVICE_ACCOUNTS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "serviceaccounts");
/// How long the token of a controller is asked to be valid, as upstream.
const TOKEN_SECONDS: u64 = 600;

/// This server's own HTTP endpoint, the way to what extension API servers serve.
#[derive(Clone)]
pub struct Endpoint {
    pub server: Server,
    pub trust: TrustBundle,
}

pub struct Settings {
    pub registry: Registry,
    pub resource_metrics: ResourceMetrics,
    pub aggregator: Arc<Aggregator>,
    /// What the server has to load before discovery is complete, by the group-version that
    /// says what there is.
    pub loading: Vec<(&'static str, StartHook)>,
    pub endpoint: Endpoint,
    /// One range, or one of each IP family; the primary family first.
    pub service_cidrs: Vec<Cidr>,
    pub cluster_cidrs: Vec<Cidr>,
    /// The certificates clients in the cluster trust the API server by, as PEM.
    pub root_ca: Arc<str>,
    pub pki: Arc<Pki>,
    /// Names and addresses of the API alone; no node gets a serving certificate for one.
    pub api_server_names: Vec<String>,
    pub informer_sync: InformerSync,
    /// None when the server applies no manifests.
    pub manifests: Option<manifests::Settings>,
    pub scheduling: v8s_scheduler::Configuration,
}

/// The controllers under the names kube-controller-manager's health checks have, with the
/// control loops that are each of them here.
pub const CONTROLLERS: [(&str, &[&str]); 42] = [
    (
        "serviceaccount-token-controller",
        &["serviceaccount-token-controller"],
    ),
    ("endpoints-controller", &["endpoint-controller"]),
    ("endpointslice-controller", &["endpointslice-controller"]),
    (
        "endpointslice-mirroring-controller",
        &["endpointslicemirroring-controller"],
    ),
    (
        "replicationcontroller-controller",
        &["replication-controller"],
    ),
    (
        "pod-garbage-collector-controller",
        &["pod-garbage-collector-controller"],
    ),
    ("resourcequota-controller", &["resourcequota-controller"]),
    ("namespace-controller", &["namespace-controller"]),
    ("serviceaccount-controller", &["serviceaccount-controller"]),
    (
        "garbage-collector-controller",
        &["garbage-collector-controller"],
    ),
    ("daemonset-controller", &["daemonset-controller"]),
    ("job-controller", &["job-controller", "job-orphan-pod"]),
    ("deployment-controller", &["deployment-controller"]),
    ("replicaset-controller", &["replicaset-controller"]),
    (
        "horizontal-pod-autoscaler-controller",
        &["horizontal-pod-autoscaler"],
    ),
    (
        "disruption-controller",
        &["disruption", "stale-pod-disruption"],
    ),
    ("statefulset-controller", &["statefulset-controller"]),
    ("cronjob-controller", &["cronjob-controller"]),
    (
        "certificatesigningrequest-signing-controller",
        &["csrsigning"],
    ),
    (
        "certificatesigningrequest-approving-controller",
        &["csrapproving"],
    ),
    (
        "certificatesigningrequest-cleaner-controller",
        &["certificatesigningrequest-cleaner-controller"],
    ),
    (
        "podcertificaterequest-cleaner-controller",
        &["podcertificaterequest-cleaner-controller"],
    ),
    ("ttl-controller", &["node-ttl"]),
    ("token-cleaner-controller", &["bootstrap-token-cleaner"]),
    ("node-ipam-controller", &["nodeipam"]),
    ("node-lifecycle-controller", &["node-lifecycle-controller"]),
    ("taint-eviction-controller", &["taint-eviction-controller"]),
    (
        "device-taint-eviction-controller",
        &["device-taint-eviction", "device-taint-eviction-rules"],
    ),
    (
        "persistentvolume-binder-controller",
        &["persistentvolume-binder"],
    ),
    (
        "persistentvolume-attach-detach-controller",
        &["attachdetach"],
    ),
    (
        "persistentvolume-expander-controller",
        &["volume-expansion"],
    ),
    (
        "clusterrole-aggregation-controller",
        &["clusterrole-aggregation"],
    ),
    (
        "persistentvolumeclaim-protection-controller",
        &["pvc-protection"],
    ),
    ("persistentvolume-protection-controller", &["pv-protection"]),
    ("ttl-after-finished-controller", &["ttl-after-finished"]),
    (
        "root-ca-certificate-publisher-controller",
        &["root-ca-certificate-publisher-controller"],
    ),
    ("ephemeral-volume-controller", &["ephemeral-volume"]),
    (
        "resourceclaim-controller",
        &["resourceclaim", "resourceclaim-claims"],
    ),
    (
        "validatingadmissionpolicy-status-controller",
        &["validatingadmissionpolicy-status"],
    ),
    (
        "volumeattributesclass-protection-controller",
        &["vac-protection"],
    ),
    ("service-cidr-controller", &["service-cidr-controller"]),
    (
        "storage-version-migrator-controller",
        &["storage-version-migrator-controller"],
    ),
];

/// Whether the control loops of this server decide on the whole cluster state: false
/// from the moment the server leads until the loops have read what they act on.
#[derive(Clone)]
pub struct InformerSync {
    leading: watch::Receiver<bool>,
    /// Whether this server has been ready since it started.
    served: watch::Receiver<bool>,
    synced: Arc<AtomicBool>,
    /// What the controllers of this term read from.
    informers: Arc<Mutex<Option<Arc<Informers>>>>,
}

impl InformerSync {
    pub fn new(leading: watch::Receiver<bool>, served: watch::Receiver<bool>) -> Self {
        Self {
            leading,
            served,
            synced: Arc::default(),
            informers: Arc::default(),
        }
    }

    fn informers(&self) -> MutexGuard<'_, Option<Arc<Informers>>> {
        self.informers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The readiness check. A server that does not lead runs no loops and passes, and so
    /// does one that was ready before: taking over the loops later takes no server out
    /// of service.
    pub fn check(&self) -> Result<(), String> {
        if *self.served.borrow() {
            Ok(())
        } else if *self.leading.borrow() && !self.synced.load(Ordering::Acquire) {
            let informers = self.informers();
            let missing = informers.as_ref().map(|informers| informers.unsynced());
            let missing = match missing {
                None => "they have not started".to_owned(),
                Some(missing) if missing.is_empty() => "the scheduler still reads".to_owned(),
                Some(missing) => format!("missing are {}", missing.join(", ")),
            };
            Err(format!(
                "the control loops have not read the cluster state yet: {missing}"
            ))
        } else {
            Ok(())
        }
    }

    /// The readiness check of the controller that is `loops`, by the same rule: whether each
    /// of them has begun to work.
    pub fn check_controller(&self, loops: &[&str]) -> Result<(), String> {
        if *self.served.borrow() || !*self.leading.borrow() {
            return Ok(());
        }
        let Some(informers) = self.informers().clone() else {
            return Err("not started".to_owned());
        };
        let waiting: Vec<&str> = loops
            .iter()
            .copied()
            .filter(|name| !informers.has_begun(name))
            .collect();
        if waiting.is_empty() {
            Ok(())
        } else {
            Err(format!("not begun: {}", waiting.join(", ")))
        }
    }

    /// Passes the check once the controllers' caches are filled and the scheduler says
    /// that its own are.
    async fn follow(
        self,
        controllers: impl Future<Output = ()>,
        mut scheduler: watch::Receiver<bool>,
    ) {
        controllers.await;
        if scheduler.wait_for(|synced| *synced).await.is_ok() {
            self.synced.store(true, Ordering::Release);
            v8s_apiserver::metrics::control_loops_synced(true);
            info!("the control loops have read the cluster");
        }
    }

    fn reset(&self) {
        self.synced.store(false, Ordering::Release);
        *self.informers() = None;
        v8s_apiserver::metrics::control_loops_synced(false);
    }
}

/// Everything served: the resources of the registry, and those of extension API servers
/// as the aggregation layer last discovered them.
struct Served {
    registry: Registry,
    aggregator: Arc<Aggregator>,
    loading: Vec<(&'static str, StartHook)>,
}

/// The resources an `APIVersionDiscovery` document lists.
fn remote_resources(remote: &RemoteVersion, document: &serde_json::Value) -> Vec<ApiResource> {
    let listed = document["resources"].as_array();
    let resources = listed.into_iter().flatten().filter_map(|resource| {
        let name = resource["resource"].as_str()?;
        let verbs = resource["verbs"].as_array();
        let verbs = verbs.into_iter().flatten().filter_map(|verb| verb.as_str());
        Some(ApiResource {
            gvr: GroupVersionResource::new(&*remote.group, &*remote.version, name),
            kind: resource["responseKind"]["kind"]
                .as_str()
                .unwrap_or_default()
                .into(),
            namespaced: resource["scope"] == "Namespaced",
            verbs: Verbs::from_names(verbs),
        })
    });
    resources.collect()
}

/// `local` with what `remote` says of extension API servers: the preferred version of
/// each of their groups, in place of a local group-version of the same name. A
/// group-version whose resources are not known is a failure, so that nobody takes the
/// rest for everything.
fn with_remote(local: Vec<ApiResource>, remote: &[RemoteVersion]) -> Discovered {
    let mut discovered = Discovered {
        resources: local,
        failures: Vec::new(),
    };
    let mut groups: Vec<&str> = Vec::new();
    for version in remote {
        discovered
            .resources
            .retain(|r| r.gvr.group != *version.group || r.gvr.version != *version.version);
        let preferred = !groups.contains(&&*version.group);
        match version.discovery.as_ref().filter(|_| !version.stale) {
            None => {
                let group_version = format!("{}/{}", version.group, version.version);
                let last = version.discovery.as_ref();
                discovered.failures.push(DiscoveryFailure {
                    message: format!("stale GroupVersion discovery: {group_version}"),
                    group_version,
                    cause: Undiscovered::Remote(last.map(|doc| remote_resources(version, doc))),
                });
            }
            Some(document) if preferred => {
                groups.push(&version.group);
                discovered
                    .resources
                    .extend(remote_resources(version, document));
            }
            Some(_) => {}
        }
    }
    discovered
}

fn still_loading(loading: &[(&'static str, StartHook)]) -> Vec<DiscoveryFailure> {
    let unfinished = loading.iter().filter(|(_, hook)| hook.check().is_err());
    unfinished
        .map(|(group_version, _)| DiscoveryFailure {
            group_version: (*group_version).to_owned(),
            message: "the server is still loading what is stored".to_owned(),
            cause: Undiscovered::Loading,
        })
        .collect()
}

impl Discovery for Served {
    fn preferred_resources(&self) -> Discovered {
        // Asked first: what is loaded by now is in what is read next.
        let unloaded = still_loading(&self.loading);
        let local = self.registry.catalog().iter().map(|info| ApiResource {
            gvr: info.gvr.clone(),
            kind: info.gvk.kind.clone(),
            namespaced: info.namespaced,
            verbs: Verbs::from_names(info.verbs.iter().copied()),
        });
        let mut discovered = with_remote(local.collect(), &self.aggregator.remote_versions());
        discovered.failures.extend(unloaded);
        discovered
    }

    fn is_remote(&self, resource: &GroupVersionResource) -> bool {
        let route = self
            .aggregator
            .proxy()
            .route(&resource.group, &resource.version);
        matches!(route, Some(Route::Remote(_)))
    }
}

/// The resource whose objects are of `kind` at `api_version`. A group-version an
/// extension API server serves is that server's alone; while nothing is known of its
/// resources, none is found.
fn scale_target(
    catalog: &Catalog,
    remote: &[RemoteVersion],
    api_version: &str,
    kind: &str,
) -> Option<ScaleTarget> {
    let (group, version) = parse_api_version(api_version).ok()?;
    let served = remote
        .iter()
        .find(|served| served.group == group && served.version == version);
    if let Some(served) = served {
        let resources = served.discovery.as_ref()?["resources"].as_array()?;
        let resource = resources
            .iter()
            .find(|resource| resource["responseKind"]["kind"] == kind)?;
        let subresources = resource["subresources"].as_array();
        return Some(ScaleTarget {
            resource: GroupVersionResource::new(group, version, resource["resource"].as_str()?),
            scalable: subresources
                .into_iter()
                .flatten()
                .any(|served| served["subresource"] == "scale"),
        });
    }
    let info = catalog.iter().find(|info| {
        *info.gvk.kind == *kind && *info.gvr.group == *group && *info.gvr.version == *version
    })?;
    Some(ScaleTarget {
        resource: info.gvr.clone(),
        scalable: info.subresources.contains(&"scale"),
    })
}

impl ScaleTargets for Served {
    fn resolve(&self, api_version: &str, kind: &str) -> Option<ScaleTarget> {
        let remote = self.aggregator.remote_versions();
        scale_target(self.registry.catalog(), &remote, api_version, kind)
    }
}

/// A controller's way to this server's HTTP endpoint: as its service account, by a token
/// the controller manager requests for it and replaces in time, as upstream's controller
/// manager does for each of its controllers.
struct AccountToken {
    manager: Arc<InProcess>,
    account: &'static str,
    endpoint: Endpoint,
    held: tokio::sync::Mutex<Option<(Arc<HttpClient>, Validity)>>,
}

/// The token of the answer to a TokenRequest made at `now`, and how long it is valid.
fn issued(answer: &[u8], now: i64) -> Result<(Token, Validity), Status> {
    let answer: serde_json::Value =
        serde_json::from_slice(answer).map_err(Status::internal_error)?;
    let status = &answer["status"];
    let token =
        Token::new(status["token"].as_str().unwrap_or_default()).map_err(Status::internal_error)?;
    let end = status["expirationTimestamp"].as_str().unwrap_or_default();
    let end: Time = end.parse().map_err(Status::internal_error)?;
    let validity = Validity {
        not_before: now,
        not_after: end.unix(),
    };
    Ok((token, validity))
}

impl AccountToken {
    /// A token of the account, which is created if it is not there.
    async fn request(&self) -> Result<(Token, Validity), Status> {
        let accounts = ResourceScope::namespaced(SERVICE_ACCOUNTS, ACCOUNT_NAMESPACE);
        let account = accounts.object(self.account);
        let options = WriteOptions::default();
        match self.manager.get(&account).await {
            Ok(_) => {}
            Err(status) if status.is_not_found() => {
                let body = serde_json::json!({"metadata": {"name": self.account}});
                match self
                    .manager
                    .create(&accounts, body.to_string().into(), &options)
                    .await
                {
                    Ok(_) => {}
                    Err(status) if status.is_already_exists() => {}
                    Err(status) => return Err(status),
                }
            }
            Err(status) => return Err(status),
        }
        let request = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": {"expirationSeconds": TOKEN_SECONDS},
        });
        let now = renewal::unix(SystemTime::now());
        let answer = self
            .manager
            .create_subresource(
                &account.subresource("token"),
                request.to_string().into(),
                &options,
            )
            .await?;
        issued(&answer, now)
    }

    async fn client(&self) -> Result<Arc<HttpClient>, Status> {
        let mut held = self.held.lock().await;
        if let Some((client, validity)) = &*held
            && renewal::remaining(*validity, renewal::unix(SystemTime::now())).is_some()
        {
            return Ok(client.clone());
        }
        let (token, validity) = self.request().await?;
        let credentials = Credentials::Token(token);
        let client = match held.take() {
            Some((client, _)) => {
                client.set_credentials(credentials);
                client
            }
            None => {
                let endpoint = self.endpoint.clone();
                let config = ClientConfig::new(endpoint.server, endpoint.trust, credentials);
                Arc::new(HttpClient::new(config).map_err(Status::internal_error)?)
            }
        };
        *held = Some((client.clone(), validity));
        Ok(client)
    }
}

/// The client of one identity among the control loops: the registry itself for what this
/// server stores, and the server's HTTP endpoint for what an extension API server serves.
struct Routed {
    /// Who the requests are made as, for what is told about them.
    identity: String,
    local: InProcess,
    /// None for the controller manager and the scheduler themselves, which are no service
    /// accounts and reach nothing an extension API server serves.
    remote: Option<Arc<AccountToken>>,
    aggregator: Arc<Aggregator>,
    refusals: Arc<Refusals>,
}

/// What the control loops asked for and were refused. A loop that may not do what it is
/// written to do is a fault in the default policy, and it would otherwise only show as
/// something that never happens.
#[derive(Default)]
struct Refusals {
    seen: Mutex<BTreeSet<Refusal>>,
    /// The identities that asked for anything.
    #[cfg(test)]
    askers: Mutex<BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Refusal {
    identity: String,
    verb: &'static str,
    resource: String,
}

impl Refusals {
    /// Tells each kind of request the authorizer refused once: the loops retry, and the
    /// kinds are few.
    fn note(
        &self,
        identity: &str,
        verb: &'static str,
        gvr: &GroupVersionResource,
        status: &Status,
    ) {
        // Admission refuses with the same status, such as in a namespace that is ending;
        // only the authorizer names who could not do what.
        if !status.is_forbidden()
            || !status
                .message
                .contains(&format!("User {identity:?} cannot "))
        {
            return;
        }
        let refusal = Refusal {
            identity: identity.to_owned(),
            verb,
            resource: gvr.to_string(),
        };
        let new = self
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(refusal);
        if new {
            warn!(identity, verb, resource = %gvr, error = %status, "a control loop was refused");
        }
    }

    #[cfg(test)]
    fn seen(&self) -> Vec<Refusal> {
        let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.iter().cloned().collect()
    }

    #[cfg(test)]
    fn asked(&self, identity: &str) {
        let mut askers = self.askers.lock().unwrap_or_else(PoisonError::into_inner);
        askers.insert(identity.to_owned());
    }

    #[cfg(test)]
    fn has_asked(&self, identity: &str) -> bool {
        let askers = self.askers.lock().unwrap_or_else(PoisonError::into_inner);
        askers.contains(identity)
    }
}

impl Routed {
    /// The client for a resource an extension API server serves, none for a resource of
    /// this server.
    async fn remote(&self, gvr: &GroupVersionResource) -> Result<Option<Arc<HttpClient>>, Status> {
        match self.aggregator.proxy().route(&gvr.group, &gvr.version) {
            Some(Route::Remote(_)) => match &self.remote {
                Some(account) => account.client().await.map(Some),
                None => Err(Status::internal_error(format_args!(
                    "{} itself reaches no extension API server",
                    self.identity
                ))),
            },
            Some(Route::Local) | None => Ok(None),
        }
    }
}

macro_rules! routed {
    ($self:ident, $verb:literal, $gvr:expr, $client:ident => $call:expr) => {
        Box::pin(async move {
            #[cfg(test)]
            $self.refusals.asked(&$self.identity);
            let result = match $self.remote($gvr).await? {
                Some($client) => $call.await,
                None => {
                    let $client = &$self.local;
                    $call.await
                }
            };
            if let Err(status) = &result {
                $self.refusals.note(&$self.identity, $verb, $gvr, status);
            }
            result
        })
    };
}

impl Client for Routed {
    fn request_bookmarks(&self) {
        self.local.request_bookmarks();
    }

    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object, Status>> {
        routed!(self, "get", &target.gvr, client => client.get(target))
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList, Status>> {
        routed!(self, "list", &scope.gvr, client => client.list(scope, options))
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream, Status>> {
        routed!(self, "watch", &scope.gvr, client => client.watch(scope, options))
    }

    fn list_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList, Status>> {
        routed!(self, "list", &scope.gvr, client => client.list_metadata(scope, options))
    }

    fn watch_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream, Status>> {
        routed!(self, "watch", &scope.gvr, client => client.watch_metadata(scope, options))
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object, Status>> {
        routed!(self, "create", &scope.gvr, client => client.create(scope, body, options))
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes, Status>> {
        routed!(self, "create", &target.gvr, client => client.create_subresource(target, body, options))
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object, Status>> {
        routed!(self, "update", &target.gvr, client => client.update(target, body, options))
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object, Status>> {
        routed!(self, "patch", &target.gvr, client => client.patch(target, patch, options))
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>, Status>> {
        routed!(self, "delete", &target.gvr, client => client.delete(target, options))
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<(), Status>> {
        routed!(self, "deletecollection", &scope.gvr, client => client.delete_collection(scope, selection, options))
    }
}

/// Gives each controller its clients, one of a kind per account, so that controllers
/// sharing an account share its token. What a controller does it does as its own service
/// account. What it follows it reads as the controller manager, as the shared informers
/// do, except what an extension API server serves: that is reached only with the token
/// of the controller's own account.
fn accounts(settings: &Settings, refusals: &Arc<Refusals>) -> Accounts {
    let refusals = refusals.clone();
    let registry = settings.registry.clone();
    let aggregator = settings.aggregator.clone();
    let endpoint = settings.endpoint.clone();
    let manager = Arc::new(InProcess::user(registry.clone(), CONTROLLER_MANAGER));
    let tokens: Mutex<HashMap<&'static str, Arc<AccountToken>>> = Mutex::default();
    type Made = HashMap<(&'static str, Purpose), Arc<dyn Client>>;
    let made: Mutex<Made> = Mutex::default();
    Arc::new(move |account, purpose| {
        let mut made = made.lock().unwrap_or_else(PoisonError::into_inner);
        let client = made.entry((account, purpose)).or_insert_with(|| {
            let mut tokens = tokens.lock().unwrap_or_else(PoisonError::into_inner);
            let token = tokens.entry(account).or_insert_with(|| {
                Arc::new(AccountToken {
                    manager: manager.clone(),
                    account,
                    endpoint: endpoint.clone(),
                    held: tokio::sync::Mutex::new(None),
                })
            });
            let (identity, local) = match purpose {
                Purpose::Act => (
                    format!("system:serviceaccount:{ACCOUNT_NAMESPACE}:{account}"),
                    InProcess::service_account(registry.clone(), ACCOUNT_NAMESPACE, account),
                ),
                Purpose::Follow => (
                    CONTROLLER_MANAGER.to_owned(),
                    InProcess::user(registry.clone(), CONTROLLER_MANAGER),
                ),
            };
            let client: Arc<dyn Client> = Arc::new(Routed {
                identity,
                local,
                remote: Some(token.clone()),
                aggregator: aggregator.clone(),
                refusals: refusals.clone(),
            });
            client
        });
        client.clone()
    })
}

/// The usage the server has scraped, as the autoscaler reads it.
struct Scraped(ResourceMetrics);

impl hpa::ResourceMetrics for Scraped {
    fn pod_metrics<'a>(
        &'a self,
        namespace: &'a str,
        selector: &'a Selector,
    ) -> BoxFuture<'a, Result<Vec<hpa::PodMetrics>, Status>> {
        let pods = self.0.pods(namespace, Some(&selector.to_string()));
        let pods = pods.map(|pods| {
            pods.into_iter()
                .filter_map(|pod| {
                    let usage = pod.usage;
                    let containers =
                        usage
                            .containers
                            .into_iter()
                            .map(|(name, usage)| ContainerMetrics {
                                name: name.into(),
                                cpu_milli: i64::try_from(usage.cpu_nanocores.div_ceil(1_000_000))
                                    .ok(),
                                memory_bytes: i64::try_from(usage.memory_bytes).ok(),
                            });
                    hpa::PodMetrics::ending_at(
                        pod.name.into(),
                        usage.timestamp_ms,
                        Duration::from_millis(usage.window_ms.try_into().ok()?),
                        containers.collect(),
                    )
                })
                .collect()
        });
        Box::pin(std::future::ready(pods))
    }
}

/// The custom and external metrics APIs, where extension API servers serve them.
struct Extensions(ExtensionApis);

impl AggregatedApi for Extensions {
    fn get<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Bytes, Status>> {
        self.0.get(path)
    }
}

/// Type checks policy expressions against the schemas the registry serves.
struct PolicyTypes(Registry);

impl TypeChecker for PolicyTypes {
    fn check(&self, policy: &serde_json::Value) -> Vec<ExpressionWarning> {
        v8s_apiserver::admission::check_types(self.0.catalog(), policy)
            .into_iter()
            .map(|found| ExpressionWarning {
                field_ref: found.field_ref,
                warning: found.warning,
            })
            .collect()
    }
}

struct SecretTokens(Registry);

impl TokenSigner for SecretTokens {
    fn sign_legacy(&self, claims: &LegacyTokenClaims<'_>) -> Result<String, TokenSignError> {
        self.0
            .secret_token(
                claims.namespace,
                claims.service_account_name,
                claims.service_account_uid,
                claims.secret_name,
            )
            .map_err(|status| TokenSignError(status.message))
    }
}

struct StoredClaims(Registry);

impl ServiceClaims for StoredClaims {
    fn repair<'a>(&'a self, go_on: &'a (dyn Fn() -> bool + Sync)) -> BoxFuture<'a, Repaired> {
        Box::pin(async move {
            let found = self.0.repair_service_claims(go_on).await;
            let of = |claim, findings: Vec<ClaimFinding>| {
                findings.into_iter().map(move |found| Finding {
                    claim,
                    object: found.object,
                    reason: found.reason,
                    message: found.message,
                })
            };
            Repaired {
                findings: of(Claim::ClusterIp, found.cluster_ips)
                    .chain(of(Claim::NodePort, found.node_ports))
                    .collect(),
                failure: found.failure,
            }
        })
    }
}

/// How long the loops get to end once they are told to; see [`run`].
const STOP_DEADLINE: Duration = Duration::from_secs(30);

fn spawn<F>(tasks: &mut JoinSet<Ended>, name: &'static str, task: F)
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tasks.spawn(supervise::watched(name, task));
}

/// As [`spawn`], for a loop whose end is no trouble to the others: when it ends, it alone is
/// started again, by another call of `make`, and never once `stop` is true. What an object
/// breaks in it then stops nothing else, for as long as that object exists.
fn spawn_alone<F, Fut>(tasks: &mut JoinSet<Ended>, name: &'static str, stop: &Shutdown, make: F)
where
    F: Fn(Shutdown) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let stopped = stop.clone();
    let made = move || make(stopped.clone());
    let kept = supervise::restarted_until(name, stop.clone(), made);
    spawn(tasks, name, kept);
}

/// Runs a loop that does not stop by itself; it does nothing once `stopped` is true.
async fn until_stopped(mut stopped: Shutdown, run: impl Future<Output = ()>) {
    tokio::select! {
        biased;
        _ = stopped.wait_for(|stop| *stop) => {}
        () = run => {}
    }
}

/// Starts every control loop; they end when `stop` turns true.
fn start(
    settings: &Settings,
    root_ca: &watch::Sender<Arc<str>>,
    stop: &Shutdown,
    refusals: &Arc<Refusals>,
) -> Result<JoinSet<Ended>, IpamError> {
    let registry = &settings.registry;
    let manager: Arc<dyn Client> = Arc::new(Routed {
        identity: CONTROLLER_MANAGER.to_owned(),
        local: InProcess::user(registry.clone(), CONTROLLER_MANAGER),
        remote: None,
        aggregator: settings.aggregator.clone(),
        refusals: refusals.clone(),
    });
    let ctx = Arc::new(Context::with_accounts(
        manager,
        Arc::new(SystemClock),
        accounts(settings, refusals),
    ));
    let served = Arc::new(Served {
        registry: registry.clone(),
        aggregator: settings.aggregator.clone(),
        loading: settings.loading.clone(),
    });
    let discovery: Arc<dyn Discovery> = served.clone();
    let selectors = ServiceSelectors::new(&ctx);
    let node_ipam = NodeIpamController::new(
        &ctx,
        &NodeIpamConfig {
            cluster_cidrs: settings.cluster_cidrs.clone(),
            node_mask_size_ipv4: NODE_MASK_IPV4,
            node_mask_size_ipv6: NODE_MASK_IPV6,
        },
    )?;
    // A Service gets a slice per IP family it has, so every family that Services can
    // have is one the controller writes.
    let address_types: Vec<AddressType> = settings
        .service_cidrs
        .iter()
        .map(|range| {
            if range.is_ipv6() {
                AddressType::IPv6
            } else {
                AddressType::IPv4
            }
        })
        .collect();
    let quota = ResourceQuotaController::new(&ctx, discovery.clone());
    let root_ca_publisher = RootCaPublisher::new(&ctx, root_ca.subscribe());
    let resource_claims = ResourceClaimController::new(&ctx);
    let device_taints = DeviceTaintEvictionController::new(&ctx);
    let queued: Vec<Arc<dyn Reconciler>> = vec![
        resource_claims.claims(),
        resource_claims,
        device_taints.rules(),
        device_taints,
        ClusterRoleAggregationController::new(&ctx),
        ValidatingAdmissionPolicyStatusController::new(
            &ctx,
            Arc::new(PolicyTypes(registry.clone())),
        ),
        HorizontalPodAutoscalerController::new(
            &ctx,
            discovery.clone(),
            Arc::new(Scraped(settings.resource_metrics.clone())),
            Arc::new(Extensions(ExtensionApis::new(
                settings.aggregator.clone(),
                HPA_USER,
            ))),
            HpaConfig::default(),
        ),
        EndpointSliceController::new(&ctx, selectors.clone(), address_types),
        EndpointSliceMirroringController::new(&ctx),
        NamespaceController::new(&ctx, discovery.clone()),
        node_ipam,
        NodeTtlController::new(&ctx),
        quota.clone(),
        root_ca_publisher.clone(),
        ServiceAccountController::new(&ctx),
        ServiceCidrController::new(&ctx),
        ServiceClaimsController::new(&ctx, Arc::new(StoredClaims(registry.clone()))),
        StorageVersionMigrationController::new(&ctx, discovery.clone()),
        TtlAfterFinishedController::new(&ctx),
    ];

    let mut tasks = JoinSet::new();
    let (shared, stopped) = (ctx.clone(), stop.clone());
    spawn(&mut tasks, "workloads", async move {
        let defaults = v8s_apiserver::registry::strategy::default_stateful_set;
        let workers = workloads::DEFAULT_WORKERS;
        workloads::run(&shared, served, defaults, workers, stopped).await;
    });
    let (shared, stopped) = (ctx.clone(), stop.clone());
    spawn(&mut tasks, "storage", async move {
        storage::run(&shared, v8s_crypto::digest::sha256, WORKERS, stopped).await;
    });
    for controller in queued {
        let name = controller.name();
        let workers = run_workers(ctx.informers.clone(), controller, WORKERS, stop.clone());
        spawn(&mut tasks, name, workers);
    }
    let endpoints = EndpointsController::new(&ctx, selectors);
    let endpoints = endpoints.run(ctx.informers.clone(), WORKERS, stop.clone());
    spawn(&mut tasks, "endpoints", endpoints);
    let shared = ctx.clone();
    spawn_alone(&mut tasks, "garbage-collector", stop, move |stopped| {
        // Its graph of owners is only right from the first list on: it begins anew.
        GarbageCollector::new(&shared, discovery.clone()).run(stopped)
    });
    let monitor = quota.run(stop.clone());
    spawn(&mut tasks, "resource-quota-monitor", monitor);
    let pod_gc = PodGcController::new(&ctx, PodGcConfig::default());
    spawn_alone(&mut tasks, "pod-garbage-collector", stop, move |stopped| {
        pod_gc.clone().run(stopped)
    });
    let lifecycle = NodeLifecycleController::new(&ctx, NodeLifecycleConfig::default());
    spawn_alone(&mut tasks, "node-lifecycle", stop, move |stopped| {
        lifecycle.clone().run(stopped)
    });
    let evictions = TaintEvictionController::new(&ctx);
    spawn_alone(&mut tasks, "taint-eviction", stop, move |stopped| {
        evictions.clone().run(stopped)
    });
    spawn_alone(
        &mut tasks,
        "root-ca-publisher-refresh",
        stop,
        move |stopped| root_ca_publisher.clone().run(stopped),
    );
    let signer = Arc::new(SecretTokens(registry.clone()));
    let tokens = ServiceAccountTokenController::new(&ctx, signer, root_ca.subscribe());
    spawn_alone(&mut tasks, "service-account-tokens", stop, move |stopped| {
        tokens.clone().run(stopped)
    });

    let scheduler: Arc<dyn Client> = Arc::new(Routed {
        identity: SCHEDULER.to_owned(),
        local: InProcess::user(registry.clone(), SCHEDULER),
        remote: None,
        aggregator: settings.aggregator.clone(),
        refusals: refusals.clone(),
    });
    let scheduling = v8s_scheduler::Config {
        configuration: settings.scheduling.clone(),
        ..v8s_scheduler::Config::default()
    };
    let (informers, scheduler_synced) = (ctx.informers.clone(), scheduling.synced.subscribe());
    let (sync, mut stopped) = (settings.informer_sync.clone(), stop.clone());
    *sync.informers() = Some(informers.clone());
    spawn(&mut tasks, "informer-sync", async move {
        let controllers = async { informers.wait_synced().await };
        // No loop ends while the server leads: this one stays when it has told.
        let told = async {
            sync.follow(controllers, scheduler_synced).await;
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = told => {}
            _ = stopped.wait_for(|stop| *stop) => {}
        }
    });
    spawn_alone(&mut tasks, "scheduler", stop, move |stopped| {
        until_stopped(
            stopped,
            v8s_scheduler::run(scheduler.clone(), scheduling.clone()),
        )
    });
    let certificates = certificates::config(
        settings.pki.clone(),
        registry.clone(),
        settings.api_server_names.clone(),
    );
    let (certificates_ctx, stopped) = (ctx.clone(), stop.clone());
    spawn(&mut tasks, "certificates", async move {
        v8s_controllers::certificates::run(&certificates_ctx, certificates, stopped).await;
    });
    if let Some(files) = settings.manifests.clone() {
        let (registry, events) = (registry.clone(), ctx.recorder("manifests"));
        spawn_alone(&mut tasks, "manifests", stop, move |stopped| {
            let run = manifests::run(files.clone(), registry.clone(), events.clone());
            until_stopped(stopped, run)
        });
    }
    let stopped = stop.clone();
    spawn(
        &mut tasks,
        "informers",
        async move { ctx.run(stopped).await },
    );
    Ok(tasks)
}

fn report_leading(leading: bool) {
    for name in ["kube-controller-manager", "kube-scheduler"] {
        v8s_controllers::framework::metrics::leading(name, leading);
    }
}

/// Waits for loops that were told to stop. Whether all of them ended within `deadline`;
/// those that did not are cut off where they stand.
async fn stopped_within(tasks: &mut JoinSet<Ended>, deadline: Duration) -> bool {
    let all = async {
        while let Some(ended) = tasks.join_next().await {
            match ended {
                Ok(Ended {
                    name,
                    panicked: true,
                }) => {
                    warn!(
                        control_loop = name,
                        "a control loop panicked while stopping"
                    );
                }
                Ok(_) => {}
                Err(error) => warn!(%error, "a control loop ended abnormally"),
            }
        }
    };
    if tokio::time::timeout(deadline, all).await.is_ok() {
        return true;
    }
    tasks.shutdown().await;
    false
}

/// Why a term of the loops is over.
enum Over {
    /// Another server leads.
    Lost,
    /// The process is shutting down.
    Gone,
    /// One of the loops ended by itself.
    Ended,
}

/// Runs the control loops whenever `leading` is true and stops them when it turns false.
/// Returns when the sender of `leading` is gone, after the loops have stopped.
///
/// No loop ends by itself while this server leads. When one does, by returning or by a
/// panic, part of the cluster is unmanaged: the end is reported under the name of the loop
/// and counted, and the loop is started again after a wait that grows while it keeps
/// happening. Most loops are started again on their own; for one the others build on, such
/// as the informers, all are stopped and started again as at the start of a term.
///
/// # Errors
/// The settings do not make a working set of controllers, or loops that were told to stop
/// did not: they were cut off, and the process must not go on as if they had left their
/// work in order.
pub async fn run(settings: Settings, mut leading: watch::Receiver<bool>) -> Result<(), Error> {
    let (root_ca, _) = watch::channel(settings.root_ca.clone());
    let refusals = Arc::default();
    let mut wait = supervise::RESTART_MIN;
    loop {
        if leading.wait_for(|leading| *leading).await.is_err() {
            return Ok(());
        }
        let (stop, stopped) = watch::channel(false);
        let mut tasks = start(&settings, &root_ca, &stopped, &refusals)?;
        info!(loops = tasks.len(), "leading: control loops started");
        report_leading(true);
        let started = Instant::now();
        let over = tokio::select! {
            lost = leading.wait_for(|leading| !*leading) => {
                if lost.is_ok() { Over::Lost } else { Over::Gone }
            }
            Some(ended) = tasks.join_next() => {
                let name = match ended {
                    Ok(Ended { name, panicked }) => {
                        error!(
                            control_loop = name,
                            panicked,
                            "a control loop ended while this server leads; starting all of them again"
                        );
                        name
                    }
                    Err(error) => {
                        error!(%error, "the watcher of a control loop ended; starting all loops again");
                        "control-loop-watcher"
                    }
                };
                v8s_apiserver::metrics::restarted(name);
                Over::Ended
            }
        };
        report_leading(false);
        // No receiver is left when every loop has ended already.
        let _ = stop.send(true);
        if !stopped_within(&mut tasks, STOP_DEADLINE).await {
            return Err(format!(
                "control loops did not stop within {}s of being told to",
                STOP_DEADLINE.as_secs()
            )
            .into());
        }
        settings.informer_sync.reset();
        info!("control loops stopped");
        match over {
            Over::Gone => return Ok(()),
            Over::Lost => wait = supervise::RESTART_MIN,
            Over::Ended => {
                if started.elapsed() >= supervise::RESTART_MAX {
                    wait = supervise::RESTART_MIN;
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(supervise::RESTART_MAX);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use v8s_apiserver::registry::{ServiceNetwork, UserInfo};

    use super::*;

    mod policy_paths;

    #[test]
    fn a_controller_renews_its_token_by_the_end_the_server_gave_it() {
        let answer = |end: &str| {
            let answer = json!({"status": {"token": "abc", "expirationTimestamp": end}});
            serde_json::to_vec(&answer).unwrap()
        };
        let now = 1_800_000_000;
        let end = Time::from_unix(now + 600).to_string();
        let (_, validity) = issued(&answer(&end), now).unwrap();
        let good = |at| renewal::remaining(validity, at).is_some();
        assert!(good(now) && good(now + 479));
        // Soon enough before the end, after it, and on a clock that was set back.
        assert!(!good(now + 480) && !good(now + 7200) && !good(now - 1));
        for end in ["", "soon"] {
            assert!(issued(&answer(end), now).is_err(), "{end:?}");
        }
    }

    /// Whether the default policy allows the certificate controller `verb` for `signer`,
    /// asked as admission asks.
    fn certificate_controller_may(registry: &Registry, verb: &str, signer: &str) -> bool {
        use v8s_apiserver::authz::{Attributes, Authorizer};

        let user = UserInfo {
            name: format!("system:serviceaccount:{ACCOUNT_NAMESPACE}:certificate-controller"),
            groups: vec![
                "system:serviceaccounts".to_owned(),
                format!("system:serviceaccounts:{ACCOUNT_NAMESPACE}"),
                "system:authenticated".to_owned(),
            ],
            ..Default::default()
        };
        let attributes = Attributes {
            user: &user,
            verb,
            is_resource_request: true,
            path: "",
            namespace: "",
            api_group: "certificates.k8s.io",
            api_version: "*",
            resource: "signers",
            subresource: "",
            name: signer,
            field_selector: "",
            label_selector: "",
        };
        registry.authorizer().authorize(&attributes).is_allowed()
    }

    #[tokio::test]
    async fn the_certificate_controller_may_decide_and_sign_for_every_signer_it_handles() {
        use v8s_controllers::certificates::{APPROVED_SIGNERS, SIGNED_SIGNERS};

        let config = Registry::store_config(v8s_store::Config::default());
        let store = v8s_store::Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
        let registry = Registry::new(store);
        registry.bootstrap().await.unwrap();
        for signer in APPROVED_SIGNERS {
            assert!(
                certificate_controller_may(&registry, "approve", signer),
                "approve {signer}"
            );
        }
        for signer in SIGNED_SIGNERS {
            assert!(
                certificate_controller_may(&registry, "sign", signer),
                "sign {signer}"
            );
        }
        assert!(!certificate_controller_may(
            &registry,
            "sign",
            "example.com/other"
        ));
        assert!(!certificate_controller_may(
            &registry,
            "approve",
            "kubernetes.io/kube-apiserver-client"
        ));
    }

    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// What the control loops of a server are started with, over an empty cluster that
    /// holds the default policy and nothing else.
    fn bootstrapped(registry: &Registry, scratch: &Scratch) -> Settings {
        use v8s_apiserver::egress::EndpointResolver;
        use v8s_apiserver::pki::PkiConfig;

        let now = std::time::SystemTime::now();
        let pki = Pki::load_or_create(
            PkiConfig {
                dir: scratch.0.join("pki"),
                key_type: v8s_crypto::alg::KeyType::DEFAULT,
                cluster_domain: "cluster.local".into(),
                service_ip: "10.43.0.1".parse().unwrap(),
                dns_names: vec!["localhost".into()],
                ip_addresses: Vec::new(),
            },
            now,
        )
        .unwrap();
        let shared = Arc::new(registry.clone());
        let aggregator = Arc::new(Aggregator::new(
            shared.clone(),
            Arc::new(EndpointResolver::new(shared)),
            pki.issue_front_proxy_client(now).unwrap(),
            StartHook::finished(),
        ));
        let (leading, served) = (watch::channel(true).1, watch::channel(false).1);
        Settings {
            registry: registry.clone(),
            resource_metrics: ResourceMetrics::new(registry.clone()),
            aggregator,
            loading: Vec::new(),
            endpoint: Endpoint {
                server: Server::parse("https://127.0.0.1:6443", None).unwrap(),
                trust: pki.server_ca().trust().clone(),
            },
            service_cidrs: vec!["10.43.0.0/16".parse().unwrap()],
            cluster_cidrs: vec!["10.42.0.0/16".parse().unwrap()],
            root_ca: pki.server_ca().trust_pem().into(),
            pki: Arc::new(pki),
            api_server_names: vec!["localhost".into()],
            informer_sync: InformerSync::new(leading, served),
            manifests: None,
            scheduling: v8s_scheduler::Configuration::default(),
        }
    }

    async fn made(admin: &InProcess, group: &str, version: &str, resource: &str, body: &Value) {
        let gvr = GroupVersionResource::new(group, version, resource);
        let scope = match body["metadata"]["namespace"].as_str() {
            Some(namespace) => ResourceScope::namespaced(gvr, namespace),
            None => ResourceScope::all(gvr),
        };
        let body = Bytes::from(serde_json::to_vec(body).unwrap());
        admin
            .create(&scope, body, &WriteOptions::default())
            .await
            .unwrap_or_else(|status| panic!("create {resource}: {status}"));
    }

    async fn exists(admin: &InProcess, resource: &str, namespace: &str, name: &str) -> bool {
        let gvr = GroupVersionResource::new("", "v1", resource);
        let target = if namespace.is_empty() {
            ResourceRef::cluster(gvr, name)
        } else {
            ResourceRef::namespaced(gvr, namespace, name)
        };
        admin.get(&target).await.is_ok()
    }

    async fn some(admin: &InProcess, group: &str, resource: &str, namespace: &str) -> bool {
        let gvr = GroupVersionResource::new(group, "v1", resource);
        let scope = ResourceScope::namespaced(gvr, namespace);
        let listed = admin.list(&scope, &ListOptions::default()).await.unwrap();
        !listed.items.is_empty()
    }

    /// Waits for `done`, and tells what the loops were refused when it does not come:
    /// that is the likeliest reason.
    async fn eventually<F, Fut>(what: &str, refusals: &Refusals, done: F)
    where
        F: Fn() -> Fut,
        Fut: Future<Output = bool>,
    {
        for _ in 0..600 {
            if done().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{what} did not happen; refused: {:#?}", refusals.seen());
    }

    fn template() -> Value {
        json!({
            "metadata": {"labels": {"app": "loops"}},
            "spec": {"containers": [{
                "name": "main",
                "image": "registry.example/loops:1",
                "resources": {"requests": {"cpu": "10m"}},
            }]},
        })
    }

    /// The default policy and the control loops are written apart, so only running them
    /// together shows a loop whose identity may not do what the loop does.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_default_policy_allows_the_control_loops_what_they_do() {
        let scratch =
            Scratch(std::env::temp_dir().join(format!("v8s-control-loops-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&scratch.0);
        std::fs::create_dir_all(&scratch.0).unwrap();
        let config = Registry::store_config(v8s_store::Config::default());
        let store = v8s_store::Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
        let registry = Registry::new(store);
        let services = ServiceNetwork::new(&["10.43.0.0/16"], 30000..=32767).unwrap();
        registry.set_service_network(services);
        registry.bootstrap().await.unwrap();
        policy_paths::assert_the_slow_paths_are_allowed(&registry);
        let settings = bootstrapped(&registry, &scratch);
        let refusals = Arc::<Refusals>::default();
        let (root_ca, _) = watch::channel(settings.root_ca.clone());
        let (stop, stopped) = watch::channel(false);
        let mut tasks = start(&settings, &root_ca, &stopped, &refusals).unwrap();
        let admin = InProcess::new(registry.clone(), "system:test");
        let selector = json!({"matchLabels": {"app": "loops"}});

        made(
            &admin,
            "",
            "v1",
            "namespaces",
            &json!({"metadata": {"name": "loops"}}),
        )
        .await;
        let template = template();
        made(
            &admin,
            "",
            "v1",
            "resourcequotas",
            &json!({
                "metadata": {"name": "loops", "namespace": "loops"},
                "spec": {"hard": {"pods": "10", "count/deployments.apps": "10"}},
            }),
        )
        .await;
        made(
            &admin,
            "",
            "v1",
            "services",
            &json!({
                "metadata": {"name": "loops", "namespace": "loops"},
                "spec": {"selector": {"app": "loops"}, "ports": [{"port": 80}]},
            }),
        )
        .await;
        made(
            &admin,
            "apps",
            "v1",
            "deployments",
            &json!({
                "metadata": {"name": "loops", "namespace": "loops"},
                "spec": {"replicas": 1, "selector": selector, "template": template},
            }),
        )
        .await;
        made(
            &admin,
            "apps",
            "v1",
            "statefulsets",
            &json!({
                "metadata": {"name": "stateful", "namespace": "loops"},
                "spec": {
                    "replicas": 1,
                    "serviceName": "loops",
                    "selector": selector,
                    "template": template,
                },
            }),
        )
        .await;
        let mut once = template.clone();
        once["spec"]["restartPolicy"] = json!("Never");
        once["metadata"] = json!({});
        made(
            &admin,
            "batch",
            "v1",
            "jobs",
            &json!({
                "metadata": {"name": "once", "namespace": "loops"},
                "spec": {"template": once},
            }),
        )
        .await;
        made(
            &admin,
            "batch",
            "v1",
            "cronjobs",
            &json!({
                "metadata": {"name": "often", "namespace": "loops"},
                "spec": {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": once}}},
            }),
        )
        .await;
        made(
            &admin,
            "policy",
            "v1",
            "poddisruptionbudgets",
            &json!({
                "metadata": {"name": "loops", "namespace": "loops"},
                "spec": {"minAvailable": 1, "selector": selector},
            }),
        )
        .await;
        made(&admin, "autoscaling", "v2", "horizontalpodautoscalers", &json!({
            "metadata": {"name": "loops", "namespace": "loops"},
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "loops"},
                "minReplicas": 1,
                "maxReplicas": 2,
                "metrics": [{"type": "Resource", "resource": {
                    "name": "cpu",
                    "target": {"type": "Utilization", "averageUtilization": 50},
                }}],
            },
        }))
        .await;

        eventually("publishing the root CA", &refusals, || {
            exists(&admin, "configmaps", "loops", "kube-root-ca.crt")
        })
        .await;
        eventually("the default service account", &refusals, || {
            exists(&admin, "serviceaccounts", "loops", "default")
        })
        .await;
        eventually("a ReplicaSet of the Deployment", &refusals, || {
            some(&admin, "apps", "replicasets", "loops")
        })
        .await;
        eventually("the pods of the workloads", &refusals, || async {
            let pods =
                ResourceScope::namespaced(GroupVersionResource::new("", "v1", "pods"), "loops");
            let listed = admin.list(&pods, &ListOptions::default()).await.unwrap();
            listed.items.len() >= 3
        })
        .await;
        eventually("an EndpointSlice of the Service", &refusals, || {
            some(&admin, "discovery.k8s.io", "endpointslices", "loops")
        })
        .await;
        eventually("the use of the quota", &refusals, || async {
            let quota = GroupVersionResource::new("", "v1", "resourcequotas");
            let target = ResourceRef::namespaced(quota, "loops", "loops");
            let stored = admin.get(&target).await.unwrap();
            let stored: Value = serde_json::from_slice(&stored.bytes).unwrap();
            stored["status"]["used"]["pods"].is_string()
        })
        .await;

        let namespace =
            ResourceRef::cluster(GroupVersionResource::new("", "v1", "namespaces"), "loops");
        admin
            .delete(&namespace, &DeleteOptions::default())
            .await
            .unwrap();
        eventually("the end of the namespace", &refusals, || async {
            !exists(&admin, "namespaces", "", "loops").await
        })
        .await;

        made(
            &admin,
            "",
            "v1",
            "namespaces",
            &json!({"metadata": {"name": "daemons"}}),
        )
        .await;
        made(
            &admin,
            "",
            "v1",
            "nodes",
            &json!({"metadata": {"name": "node-1"}}),
        )
        .await;
        made(
            &admin,
            "apps",
            "v1",
            "daemonsets",
            &json!({
                "metadata": {"name": "daemon", "namespace": "daemons"},
                "spec": {"selector": selector, "template": template},
            }),
        )
        .await;
        eventually("a pod range for the node", &refusals, || async {
            let node = ResourceRef::cluster(GroupVersionResource::new("", "v1", "nodes"), "node-1");
            let stored = admin.get(&node).await.unwrap();
            let stored: Value = serde_json::from_slice(&stored.bytes).unwrap();
            stored["spec"]["podCIDR"].is_string()
        })
        .await;
        eventually("the pod of the DaemonSet", &refusals, || {
            some(&admin, "", "pods", "daemons")
        })
        .await;

        let paths = policy_paths::Paths {
            registry: &registry,
            admin: &admin,
            refusals: &refusals,
        };
        paths.walk().await;
        paths.assert_every_account_was_put_to_the_test().await;

        eventually(
            "every controller the health checks name",
            &refusals,
            || async {
                let informers = settings.informer_sync.informers().clone().unwrap();
                CONTROLLERS
                    .iter()
                    .flat_map(|(_, loops)| loops.iter())
                    .all(|name| informers.has_begun(name))
            },
        )
        .await;

        // The loops that had nothing to wait for above get to make their first requests.
        tokio::time::sleep(Duration::from_secs(3)).await;
        stop.send_replace(true);
        assert!(stopped_within(&mut tasks, STOP_DEADLINE).await);
        assert_eq!(
            refusals.seen(),
            Vec::new(),
            "requests the default policy refuses"
        );
    }

    const NODE_CLIENT: &str = "kubernetes.io/kube-apiserver-client-kubelet";
    const NODE_SERVING: &str = "kubernetes.io/kubelet-serving";

    fn bootstrapper() -> UserInfo {
        UserInfo {
            name: "system:bootstrap:abcdef".to_owned(),
            groups: vec![
                "system:bootstrappers".to_owned(),
                "system:authenticated".to_owned(),
            ],
            ..Default::default()
        }
    }

    /// Asks for a certificate that says its holder is `node`; the certificate, or the
    /// reason there is none.
    async fn certified(
        registry: &Registry,
        user: UserInfo,
        (request, signer): (&str, &str),
        node: &str,
        key: &v8s_crypto::key::PrivateKey,
    ) -> Result<Vec<u8>, String> {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        use v8s_crypto::cert::{LeafSpec, Usage};

        let serves = signer == NODE_SERVING;
        let names = [node.to_owned()];
        let spec = LeafSpec {
            common_name: &format!("system:node:{node}"),
            organization: Some("system:nodes"),
            usage: if serves { Usage::Server } else { Usage::Client },
            dns_names: if serves { &names } else { &[] },
            ip_addresses: &[],
        };
        let der = STANDARD.encode(v8s_crypto::csr::create(&spec, key).unwrap());
        let lines: Vec<String> = der
            .as_bytes()
            .chunks(64)
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect();
        let pem = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            lines.join("\n")
        );
        let usage = if serves { "server auth" } else { "client auth" };
        let body = json!({
            "metadata": {"name": request},
            "spec": {
                "request": STANDARD.encode(pem),
                "signerName": signer,
                "usages": ["digital signature", usage],
            },
        });
        let client = InProcess::acting_as(registry.clone(), user);
        made(
            &client,
            "certificates.k8s.io",
            "v1",
            "certificatesigningrequests",
            &body,
        )
        .await;
        let admin = InProcess::new(registry.clone(), "system:test");
        let requests =
            GroupVersionResource::new("certificates.k8s.io", "v1", "certificatesigningrequests");
        let target = ResourceRef::cluster(requests, request);
        for _ in 0..600 {
            let stored = admin.get(&target).await.unwrap();
            let stored: Value = serde_json::from_slice(&stored.bytes).unwrap();
            let status = &stored["status"];
            if let Some(certificate) = status["certificate"].as_str() {
                return Ok(STANDARD.decode(certificate).unwrap());
            }
            let conditions = status["conditions"].as_array().cloned().unwrap_or_default();
            if let Some(refused) = conditions.iter().find(|c| c["type"] != "Approved") {
                return Err(refused["reason"].as_str().unwrap().to_owned());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("nothing was decided about {request}");
    }

    /// The life of a node name through the real approver, signer, authorities and records:
    /// first come, renewed, taken away, given to another machine.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_name_is_joined_renewed_revoked_and_given_away() {
        use v8s_apiserver::authn::{AgentToken, AgentTokens, TokenAuthenticator};
        use v8s_apiserver::registry::node_identity::{Claim, KeyRole, ServerNode};
        use v8s_crypto::alg::KeyType;
        use v8s_crypto::key::PrivateKey;

        let scratch =
            Scratch(std::env::temp_dir().join(format!("v8s-node-names-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&scratch.0);
        std::fs::create_dir_all(&scratch.0).unwrap();
        let config = Registry::store_config(v8s_store::Config::default());
        let store = v8s_store::Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
        let registry = Registry::new(store);
        registry.bootstrap().await.unwrap();
        let server = ServerNode {
            names: vec!["192.0.2.1".to_owned()],
            serving: [0; 48],
            member: 0,
        };
        let claimed = registry
            .node_identities()
            .claim("s1", &server, &BTreeSet::new())
            .await;
        claimed.unwrap();
        let admin = InProcess::new(registry.clone(), "system:test");
        let object = json!({"metadata": {"name": "s1"}});
        made(&admin, "", "v1", "nodes", &object).await;
        let settings = bootstrapped(&registry, &scratch);
        let refusals = Arc::<Refusals>::default();
        let (root_ca, _) = watch::channel(settings.root_ca.clone());
        let (stop, stopped) = watch::channel(false);
        let mut tasks = start(&settings, &root_ca, &stopped, &refusals).unwrap();

        let key = || PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let (joined, thief, renewed, serving) = (key(), key(), key(), key());
        let (other, successor) = (key(), key());
        let taken = |key: &PrivateKey| {
            let pin = key.public_key().pin();
            let nodes = registry.node_identities();
            nodes.holds("n1", KeyRole::Client, &pin).unwrap()
        };
        let node = || UserInfo {
            name: "system:node:n1".to_owned(),
            groups: vec!["system:nodes".to_owned(), "system:authenticated".to_owned()],
            ..Default::default()
        };
        let ask = |user, request, signer, name, key| {
            certified(&registry, user, (request, signer), name, key)
        };

        // The name goes to the first machine, before it has a Node object.
        let first = ask(bootstrapper(), "first", NODE_CLIENT, "n1", &joined).await;
        assert!(first.is_ok(), "{first:?}");
        assert!(taken(&joined));
        let denied = |reason: &str| Err(reason.to_owned());
        let stolen = ask(bootstrapper(), "stolen", NODE_CLIENT, "n1", &thief).await;
        assert_eq!(stolen, denied("NodeKeyMismatch"));
        assert!(!taken(&thief));
        // Nor does the node of a server go to anybody.
        let squatted = ask(bootstrapper(), "squatted", NODE_CLIENT, "s1", &thief).await;
        assert_eq!(squatted, denied("NodeIsServer"));

        // Nor when the server goes by another name and its former Node is still there.
        let claimed = registry
            .node_identities()
            .claim("s2", &server, &BTreeSet::new())
            .await;
        assert_eq!(claimed.unwrap(), Claim::Held);
        let squatted = ask(bootstrapper(), "former", NODE_CLIENT, "s1", &thief).await;
        assert_eq!(squatted, denied("NodeExists"));

        // A token for another node does not reach to a name that is free.
        let tokens = AgentTokens::default();
        let limited = ["n9".to_owned()];
        let token = AgentToken {
            id: "abcdef",
            secret: "q7x2m9k4w8r5t1zp",
            nodes: Some(&limited),
        };
        tokens.accept(&[token], None);
        let mut holder = tokens
            .authenticate_token("abcdef.q7x2m9k4w8r5t1zp", SystemTime::now())
            .unwrap()
            .unwrap();
        holder.groups.push("system:authenticated".to_owned());
        let beyond = ask(holder.clone(), "beyond", NODE_CLIENT, "n8", &thief).await;
        assert_eq!(beyond, denied("NodeNameNotAllowed"));
        let within = ask(holder, "within", NODE_CLIENT, "n9", &other).await;
        assert!(within.is_ok(), "{within:?}");

        // The node renews with a key of its own choice and gets one to serve with.
        let object = json!({
            "metadata": {"name": "n1"},
            "status": {"addresses": [{"type": "Hostname", "address": "n1"}]},
        });
        made(&admin, "", "v1", "nodes", &object).await;
        let renewal = ask(node(), "renewal", NODE_CLIENT, "n1", &renewed).await;
        assert!(renewal.is_ok(), "{renewal:?}");
        assert!(taken(&renewed) && taken(&joined));
        let serves = ask(node(), "serving", NODE_SERVING, "n1", &serving).await;
        assert!(serves.is_ok(), "{serves:?}");
        let nodes = registry.node_identities();
        assert!(nodes.serves("n1", &serving.public_key().pin()).unwrap());

        // Deleting the object of an honest node takes nothing from it.
        let object = ResourceRef::cluster(GroupVersionResource::new("", "v1", "nodes"), "n1");
        admin
            .delete(&object, &DeleteOptions::default())
            .await
            .unwrap();
        assert!(taken(&renewed));
        let stolen = ask(bootstrapper(), "stolen-again", NODE_CLIENT, "n1", &thief).await;
        assert_eq!(stolen, denied("NodeKeyMismatch"));

        nodes.revoke("n1").await.unwrap();
        assert!(!taken(&joined) && !taken(&renewed));
        assert!(!nodes.serves("n1", &serving.public_key().pin()).unwrap());
        for (request, user) in [("late-renewal", node()), ("rejoin", bootstrapper())] {
            let refused = ask(user, request, NODE_CLIENT, "n1", &renewed).await;
            assert_eq!(refused, denied("NodeRevoked"), "{request}");
        }

        nodes.allow("n1", &BTreeSet::new()).await.unwrap();
        assert!(!taken(&renewed));
        let next = ask(bootstrapper(), "successor", NODE_CLIENT, "n1", &successor).await;
        assert!(next.is_ok(), "{next:?}");
        assert!(taken(&successor) && !taken(&renewed));
        assert!(!nodes.serves("n1", &serving.public_key().pin()).unwrap());

        stop.send_replace(true);
        assert!(stopped_within(&mut tasks, STOP_DEADLINE).await);
        assert_eq!(refusals.seen(), Vec::new());
    }

    #[tokio::test]
    async fn loops_that_end_when_told_are_waited_for() {
        let (stop, stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();
        for name in ["one", "two"] {
            let mut stopped = stopped.clone();
            spawn(&mut tasks, name, async move {
                let _ = stopped.wait_for(|stop| *stop).await;
            });
        }
        stop.send_replace(true);
        assert!(stopped_within(&mut tasks, Duration::from_secs(10)).await);
        assert!(tasks.is_empty());
    }

    #[tokio::test]
    async fn a_loop_that_does_not_stop_is_cut_off_and_reported() {
        let mut tasks = JoinSet::new();
        let alive = Arc::new(());
        let held = alive.clone();
        spawn(&mut tasks, "deaf", async move {
            let _held = held;
            std::future::pending::<()>().await;
        });
        assert!(!stopped_within(&mut tasks, Duration::from_millis(20)).await);
        assert!(tasks.is_empty());
        for _ in 0..1000 {
            if Arc::strong_count(&alive) == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("the loop is still running");
    }

    #[tokio::test]
    async fn the_end_of_a_loop_is_told_with_its_name() {
        let mut tasks = JoinSet::new();
        spawn(&mut tasks, "returns", async {});
        let ended = tasks.join_next().await.unwrap().unwrap();
        assert_eq!((ended.name, ended.panicked), ("returns", false));
        let fails = true;
        spawn(&mut tasks, "panics", async move {
            assert!(!fails, "the loop panics");
        });
        let ended = tasks.join_next().await.unwrap().unwrap();
        assert_eq!((ended.name, ended.panicked), ("panics", true));
    }

    #[tokio::test(start_paused = true)]
    async fn a_loop_that_panics_is_started_again_alone_and_not_without_the_lead() {
        use std::sync::atomic::AtomicUsize;

        let (stop, stopped) = watch::channel(false);
        let (steady, broken) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let mut tasks = JoinSet::new();
        for (name, starts, breaks) in [("steady", &steady, false), ("broken", &broken, true)] {
            let starts = starts.clone();
            spawn_alone(&mut tasks, name, &stopped, move |mut stopped| {
                starts.fetch_add(1, Ordering::Relaxed);
                async move {
                    assert!(!breaks, "an object breaks the loop");
                    let _ = stopped.wait_for(|stop| *stop).await;
                }
            });
        }
        let ended = tokio::time::timeout(Duration::from_secs(120), tasks.join_next()).await;
        assert!(ended.is_err(), "no end reaches the owner of the loops");
        assert_eq!(steady.load(Ordering::Relaxed), 1);
        let starts = broken.load(Ordering::Relaxed);
        assert!(starts > 5, "started again {starts} times");

        // The broken loop waits up to a minute for its next start, longer than the loops
        // have to end.
        stop.send_replace(true);
        assert!(stopped_within(&mut tasks, Duration::from_secs(1)).await);
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(broken.load(Ordering::Relaxed), starts);
    }

    #[tokio::test]
    async fn a_loop_without_a_stop_of_its_own_does_nothing_once_told_to() {
        let (_stop, stopped) = watch::channel(true);
        let mut acted = false;
        until_stopped(stopped, async { acted = true }).await;
        assert!(!acted);
    }

    fn local(group: &str, version: &str, resource: &str) -> ApiResource {
        ApiResource {
            gvr: GroupVersionResource::new(group, version, resource),
            kind: "Kind".into(),
            namespaced: true,
            verbs: Verbs::ALL,
        }
    }

    fn remote(version: &str, discovered: bool, stale: bool) -> RemoteVersion {
        let document = json!({"version": version, "resources": [{
            "resource": "flunders",
            "responseKind": {"group": "wardle.example.com", "version": version, "kind": "Flunder"},
            "scope": "Namespaced",
            "verbs": ["delete", "deletecollection", "get", "list", "watch"],
        }]});
        RemoteVersion {
            group: "wardle.example.com".to_owned(),
            version: version.to_owned(),
            discovery: discovered.then_some(document),
            stale,
        }
    }

    #[test]
    fn an_extension_api_server_adds_its_preferred_version() {
        let pods = local("", "v1", "pods");
        let versions = [remote("v1", true, false), remote("v1alpha1", true, false)];
        let discovered = with_remote(vec![pods.clone()], &versions);
        assert!(discovered.failures.is_empty());
        let flunders = ApiResource {
            gvr: GroupVersionResource::new("wardle.example.com", "v1", "flunders"),
            kind: "Flunder".into(),
            namespaced: true,
            verbs: Verbs::from_names(["delete", "deletecollection", "get", "list", "watch"]),
        };
        assert_eq!(discovered.resources, [pods, flunders]);
    }

    #[test]
    fn a_group_version_that_does_not_answer_is_a_failure() {
        let served = with_remote(Vec::new(), &[remote("v1", true, false)]).resources;
        for (unknown, last) in [
            (remote("v1", false, true), None),
            (remote("v1", true, true), Some(served)),
        ] {
            let discovered = with_remote(vec![local("", "v1", "pods")], &[unknown]);
            assert_eq!(discovered.resources.len(), 1);
            assert_eq!(discovered.failures[0].cause, Undiscovered::Remote(last));
            assert_eq!(
                discovered.failure_message().as_deref(),
                Some(
                    "unable to retrieve the complete list of server APIs: \
                     wardle.example.com/v1: stale GroupVersion discovery: wardle.example.com/v1"
                )
            );
        }
    }

    #[test]
    fn what_the_server_has_not_loaded_is_a_failure_of_discovery() {
        let hook = StartHook::default();
        let loading = [
            ("apiextensions.k8s.io/v1", hook.clone()),
            ("apiregistration.k8s.io/v1", StartHook::finished()),
        ];
        let failures = still_loading(&loading);
        let missing: Vec<&str> = failures.iter().map(|f| &*f.group_version).collect();
        assert_eq!(missing, ["apiextensions.k8s.io/v1"]);
        hook.finish();
        assert!(still_loading(&loading).is_empty());
    }

    #[test]
    fn a_remote_group_version_replaces_the_local_one_of_its_name() {
        let own = local("wardle.example.com", "v1", "fischers");
        let discovered = with_remote(vec![own], &[remote("v1", true, false)]);
        let names: Vec<&str> = discovered
            .resources
            .iter()
            .map(|r| &*r.gvr.resource)
            .collect();
        assert_eq!(names, ["flunders"]);
    }

    #[test]
    fn every_owner_kind_that_is_served_has_a_scale_target() {
        let resolve = |catalog: &Catalog, remote: &[RemoteVersion], api_version: &str, kind| {
            scale_target(catalog, remote, api_version, kind)
                .map(|target| (target.resource.to_string(), target.scalable))
        };
        let found = |group: &str, version: &str, resource: &str, scalable: bool| {
            let resource = GroupVersionResource::new(group, version, resource);
            Some((resource.to_string(), scalable))
        };
        let catalog = Catalog::builtin();
        for (api_version, kind, expected) in [
            (
                "apps/v1",
                "Deployment",
                found("apps", "v1", "deployments", true),
            ),
            (
                "apps/v1",
                "ReplicaSet",
                found("apps", "v1", "replicasets", true),
            ),
            (
                "apps/v1",
                "StatefulSet",
                found("apps", "v1", "statefulsets", true),
            ),
            (
                "v1",
                "ReplicationController",
                found("", "v1", "replicationcontrollers", true),
            ),
            (
                "apps/v1",
                "DaemonSet",
                found("apps", "v1", "daemonsets", false),
            ),
            ("batch/v1", "Job", found("batch", "v1", "jobs", false)),
            ("v1", "Node", found("", "v1", "nodes", false)),
            ("apps/v1beta1", "Deployment", None),
            ("batch/v1", "Deployment", None),
            ("a/b/c", "Deployment", None),
            ("wardle.example.com/v1", "Flunder", None),
        ] {
            let target = resolve(&catalog, &[], api_version, kind);
            assert_eq!(target, expected, "{api_version} {kind}");
        }

        let mut scaled = remote("v1", true, false);
        if let Some(document) = &mut scaled.discovery {
            document["resources"][0]["subresources"] =
                json!([{"subresource": "status"}, {"subresource": "scale"}]);
        }
        let flunders =
            |version, scalable| found("wardle.example.com", version, "flunders", scalable);
        let versions = [scaled, remote("v1alpha1", true, false)];
        for (version, scalable) in [("v1", true), ("v1alpha1", false)] {
            let api_version = format!("wardle.example.com/{version}");
            assert_eq!(
                resolve(&catalog, &versions, &api_version, "Flunder"),
                flunders(version, scalable)
            );
        }
        let silent = [remote("v1", false, true)];
        assert_eq!(
            resolve(&catalog, &silent, "wardle.example.com/v1", "Flunder"),
            None
        );
    }

    #[tokio::test]
    async fn a_leader_is_ready_once_controllers_and_scheduler_have_read_the_cluster() {
        let (leadership, leading) = watch::channel(false);
        let (ready, served) = watch::channel(false);
        let sync = InformerSync::new(leading, served);
        assert_eq!(sync.check(), Ok(()), "a follower runs no loops");

        leadership.send_replace(true);
        assert!(
            sync.check()
                .unwrap_err()
                .contains("not read the cluster state")
        );
        let loops = ["job-controller", "job-orphan-pod"];
        assert_eq!(sync.check_controller(&loops), Err("not started".to_owned()));
        let informers = Arc::new(Informers::new(Arc::new(InProcess::new(
            Registry::new(
                v8s_store::Store::open(
                    Box::new(v8s_store::Memory::new()),
                    Registry::store_config(v8s_store::Config::default()),
                )
                .unwrap(),
            ),
            "system:test",
        ))));
        *sync.informers() = Some(informers.clone());
        informers.begin("job-controller");
        assert_eq!(
            sync.check_controller(&loops),
            Err("not begun: job-orphan-pod".to_owned())
        );
        informers.begin("job-orphan-pod");
        assert_eq!(sync.check_controller(&loops), Ok(()));
        let (controllers_synced, controllers) = tokio::sync::oneshot::channel::<()>();
        let (scheduler_synced, scheduler) = watch::channel(false);
        let following = tokio::spawn(sync.clone().follow(
            async {
                let _ = controllers.await;
            },
            scheduler,
        ));
        scheduler_synced.send_replace(true);
        tokio::task::yield_now().await;
        assert!(
            sync.check().is_err(),
            "the controllers have not read it yet"
        );
        controllers_synced.send(()).unwrap();
        following.await.unwrap();
        assert_eq!(sync.check(), Ok(()));

        // Leading again starts from nothing,
        sync.reset();
        assert!(sync.check().is_err());
        leadership.send_replace(false);
        assert_eq!(sync.check(), Ok(()));
        // but takes a server that was ready before out of service no more.
        ready.send_replace(true);
        leadership.send_replace(true);
        assert_eq!(sync.check(), Ok(()));
    }
}
