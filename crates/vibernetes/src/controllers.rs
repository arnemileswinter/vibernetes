//! The control loops of the cluster: the controllers and the scheduler. They run only
//! while this server leads, and keep nothing between terms: all they know is derived from
//! the API again when a term starts.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{error, info, warn};
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, WatchOptions,
    WatchStream, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::selector::labels::Selector;
use v8s_api::status::Status;
use v8s_apiserver::aggregator::Aggregator;
use v8s_apiserver::aggregator::discovery::RemoteVersion;
use v8s_apiserver::aggregator::proxy::Route;
use v8s_apiserver::inprocess::InProcess;
use v8s_apiserver::pki::Pki;
use v8s_apiserver::registry::Registry;
use v8s_apiserver::resource_metrics::{ExtensionApis, ResourceMetrics};
use v8s_client::{Config as ClientConfig, Credentials, HttpClient, Server, Token};
use v8s_controllers::cidr::Cidr;
use v8s_controllers::clusterroleaggregation::ClusterRoleAggregationController;
use v8s_controllers::devicetainteviction::DeviceTaintEvictionController;
use v8s_controllers::discovery::{ApiResource, Discovered, Discovery, DiscoveryFailure, Verbs};
use v8s_controllers::disruption::BuiltinScaleTargets;
use v8s_controllers::endpoints::EndpointsController;
use v8s_controllers::endpointslice::{AddressType, EndpointSliceController, ServiceSelectors};
use v8s_controllers::endpointslice_mirroring::EndpointSliceMirroringController;
use v8s_controllers::framework::{
    Accounts, Context, Reconciler, Shutdown, SystemClock, run_workers,
};
use v8s_controllers::garbagecollector::GarbageCollector;
use v8s_controllers::hpa::{
    self, AggregatedApi, ContainerMetrics, HorizontalPodAutoscalerController, HpaConfig,
};
use v8s_controllers::namespace::NamespaceController;
use v8s_controllers::nodeipam::{IpamError, NodeIpamConfig, NodeIpamController};
use v8s_controllers::nodelifecycle::{NodeLifecycleConfig, NodeLifecycleController};
use v8s_controllers::podgc::{PodGcConfig, PodGcController};
use v8s_controllers::resourceclaim::ResourceClaimController;
use v8s_controllers::resourcequota::ResourceQuotaController;
use v8s_controllers::root_ca_publisher::RootCaPublisher;
use v8s_controllers::serviceaccount::ServiceAccountController;
use v8s_controllers::serviceaccount_token::{
    LegacyTokenClaims, ServiceAccountTokenController, TokenSignError, TokenSigner,
};
use v8s_controllers::servicecidr::ServiceCidrController;
use v8s_controllers::storage;
use v8s_controllers::storageversionmigration::StorageVersionMigrationController;
use v8s_controllers::tainteviction::TaintEvictionController;
use v8s_controllers::ttlafterfinished::TtlAfterFinishedController;
use v8s_controllers::validatingadmissionpolicy_status::{
    ExpressionWarning, TypeChecker, ValidatingAdmissionPolicyStatusController,
};
use v8s_controllers::workloads;
use v8s_crypto::cert::TrustBundle;
use vibernetes::supervise::{self, Ended};

use crate::Error;
use crate::certificates;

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
/// How long the token of a controller is valid, as upstream, and when it is replaced.
const TOKEN_SECONDS: u64 = 600;
const TOKEN_RENEWAL: Duration = Duration::from_secs(TOKEN_SECONDS / 2);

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
}

/// Whether the control loops of this server decide on the whole cluster state: false
/// from the moment the server leads until the loops have read what they act on.
#[derive(Clone)]
pub struct InformerSync {
    leading: watch::Receiver<bool>,
    /// Whether this server has been ready since it started.
    served: watch::Receiver<bool>,
    synced: Arc<AtomicBool>,
}

impl InformerSync {
    pub fn new(leading: watch::Receiver<bool>, served: watch::Receiver<bool>) -> Self {
        Self {
            leading,
            served,
            synced: Arc::default(),
        }
    }

    /// The readiness check. A server that does not lead runs no loops and passes, and so
    /// does one that was ready before: taking over the loops later takes no server out
    /// of service.
    pub fn check(&self) -> Result<(), String> {
        if *self.served.borrow() {
            Ok(())
        } else if *self.leading.borrow() && !self.synced.load(Ordering::Acquire) {
            Err("the control loops have not read the cluster state yet".to_owned())
        } else {
            Ok(())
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
        v8s_apiserver::metrics::control_loops_synced(false);
    }
}

/// Everything served: the resources of the registry, and those of extension API servers
/// as the aggregation layer last discovered them.
struct Served {
    registry: Registry,
    aggregator: Arc<Aggregator>,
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
                discovered.failures.push(DiscoveryFailure {
                    message: format!("stale GroupVersion discovery: {group_version}"),
                    group_version,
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

impl Discovery for Served {
    fn preferred_resources(&self) -> Discovered {
        let local = self.registry.catalog().iter().map(|info| ApiResource {
            gvr: info.gvr.clone(),
            kind: info.gvk.kind.clone(),
            namespaced: info.namespaced,
            verbs: Verbs::from_names(info.verbs.iter().copied()),
        });
        with_remote(local.collect(), &self.aggregator.remote_versions())
    }

    fn is_remote(&self, resource: &GroupVersionResource) -> bool {
        let route = self
            .aggregator
            .proxy()
            .route(&resource.group, &resource.version);
        matches!(route, Some(Route::Remote(_)))
    }
}

/// A controller's way to this server's HTTP endpoint: as its service account, by a token
/// the controller manager requests for it and replaces in time, as upstream's controller
/// manager does for each of its controllers.
struct AccountToken {
    manager: Arc<InProcess>,
    account: &'static str,
    endpoint: Endpoint,
    held: tokio::sync::Mutex<Option<(Arc<HttpClient>, Instant)>>,
}

impl AccountToken {
    /// A token of the account, which is created if it is not there.
    async fn request(&self) -> Result<Token, Status> {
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
        let answer = self
            .manager
            .create_subresource(
                &account.subresource("token"),
                request.to_string().into(),
                &options,
            )
            .await?;
        let answer: serde_json::Value =
            serde_json::from_slice(&answer).map_err(Status::internal_error)?;
        let token = answer["status"]["token"].as_str().unwrap_or_default();
        Token::new(token).map_err(Status::internal_error)
    }

    async fn client(&self) -> Result<Arc<HttpClient>, Status> {
        let mut held = self.held.lock().await;
        let now = Instant::now();
        if let Some((client, renewal)) = &*held
            && now < *renewal
        {
            return Ok(client.clone());
        }
        let credentials = Credentials::Token(self.request().await?);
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
        *held = Some((client.clone(), now + TOKEN_RENEWAL));
        Ok(client)
    }
}

/// The client of one identity among the control loops: the registry itself for what this
/// server stores, and the server's HTTP endpoint for what an extension API server serves.
struct Routed {
    local: InProcess,
    /// None for the controller manager itself, which is no service account and reaches
    /// nothing an extension API server serves.
    remote: Option<AccountToken>,
    aggregator: Arc<Aggregator>,
}

impl Routed {
    /// The client for a resource an extension API server serves, none for a resource of
    /// this server.
    async fn remote(&self, gvr: &GroupVersionResource) -> Result<Option<Arc<HttpClient>>, Status> {
        match self.aggregator.proxy().route(&gvr.group, &gvr.version) {
            Some(Route::Remote(_)) => match &self.remote {
                Some(account) => account.client().await.map(Some),
                None => Err(Status::internal_error(format_args!(
                    "{CONTROLLER_MANAGER} itself reaches no extension API server"
                ))),
            },
            Some(Route::Local) | None => Ok(None),
        }
    }
}

macro_rules! routed {
    ($self:ident, $gvr:expr, $client:ident => $call:expr) => {
        Box::pin(async move {
            match $self.remote($gvr).await? {
                Some($client) => $call.await,
                None => {
                    let $client = &$self.local;
                    $call.await
                }
            }
        })
    };
}

impl Client for Routed {
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object, Status>> {
        routed!(self, &target.gvr, client => client.get(target))
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList, Status>> {
        routed!(self, &scope.gvr, client => client.list(scope, options))
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream, Status>> {
        routed!(self, &scope.gvr, client => client.watch(scope, options))
    }

    fn list_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList, Status>> {
        routed!(self, &scope.gvr, client => client.list_metadata(scope, options))
    }

    fn watch_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream, Status>> {
        routed!(self, &scope.gvr, client => client.watch_metadata(scope, options))
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object, Status>> {
        routed!(self, &scope.gvr, client => client.create(scope, body, options))
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes, Status>> {
        routed!(self, &target.gvr, client => client.create_subresource(target, body, options))
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object, Status>> {
        routed!(self, &target.gvr, client => client.update(target, body, options))
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object, Status>> {
        routed!(self, &target.gvr, client => client.patch(target, patch, options))
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>, Status>> {
        routed!(self, &target.gvr, client => client.delete(target, options))
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<(), Status>> {
        routed!(self, &scope.gvr, client => client.delete_collection(scope, selection, options))
    }
}

/// Gives each controller the client of its own service account, one per account, so
/// that controllers sharing an account share its token.
fn accounts(settings: &Settings) -> Accounts {
    let registry = settings.registry.clone();
    let aggregator = settings.aggregator.clone();
    let endpoint = settings.endpoint.clone();
    let manager = Arc::new(InProcess::user(registry.clone(), CONTROLLER_MANAGER));
    let made: Mutex<HashMap<&'static str, Arc<dyn Client>>> = Mutex::default();
    Arc::new(move |account| {
        let mut made = made.lock().unwrap_or_else(PoisonError::into_inner);
        let client = made.entry(account).or_insert_with(|| {
            let client: Arc<dyn Client> = Arc::new(Routed {
                local: InProcess::service_account(registry.clone(), ACCOUNT_NAMESPACE, account),
                remote: Some(AccountToken {
                    manager: manager.clone(),
                    account,
                    endpoint: endpoint.clone(),
                    held: tokio::sync::Mutex::new(None),
                }),
                aggregator: aggregator.clone(),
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

/// How long the loops get to end once they are told to; see [`run`].
const STOP_DEADLINE: Duration = Duration::from_secs(30);

fn spawn<F>(tasks: &mut JoinSet<Ended>, name: &'static str, task: F)
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tasks.spawn(supervise::watched(name, task));
}

/// Starts every control loop; they end when `stop` turns true.
fn start(
    settings: &Settings,
    root_ca: &watch::Sender<Arc<str>>,
    stop: &Shutdown,
) -> Result<JoinSet<Ended>, IpamError> {
    let registry = &settings.registry;
    let manager: Arc<dyn Client> = Arc::new(Routed {
        local: InProcess::user(registry.clone(), CONTROLLER_MANAGER),
        remote: None,
        aggregator: settings.aggregator.clone(),
    });
    let ctx = Arc::new(Context::with_accounts(
        manager,
        Arc::new(SystemClock),
        accounts(settings),
    ));
    let discovery: Arc<dyn Discovery> = Arc::new(Served {
        registry: registry.clone(),
        aggregator: settings.aggregator.clone(),
    });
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
        quota.clone(),
        root_ca_publisher.clone(),
        ServiceAccountController::new(&ctx),
        ServiceCidrController::new(&ctx),
        StorageVersionMigrationController::new(&ctx, discovery.clone()),
        TtlAfterFinishedController::new(&ctx),
    ];

    let mut tasks = JoinSet::new();
    let (shared, stopped) = (ctx.clone(), stop.clone());
    spawn(&mut tasks, "workloads", async move {
        let targets = Arc::new(BuiltinScaleTargets);
        workloads::run(&shared, targets, workloads::DEFAULT_WORKERS, stopped).await;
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
    let collector = GarbageCollector::new(&ctx, discovery).run(stop.clone());
    spawn(&mut tasks, "garbage-collector", collector);
    spawn(
        &mut tasks,
        "resource-quota-monitor",
        quota.run(stop.clone()),
    );
    let pod_gc = PodGcController::new(&ctx, PodGcConfig::default()).run(stop.clone());
    spawn(&mut tasks, "pod-garbage-collector", pod_gc);
    let lifecycle = NodeLifecycleController::new(&ctx, NodeLifecycleConfig::default());
    spawn(&mut tasks, "node-lifecycle", lifecycle.run(stop.clone()));
    let evictions = TaintEvictionController::new(&ctx).run(stop.clone());
    spawn(&mut tasks, "taint-eviction", evictions);
    let publisher = root_ca_publisher.run(stop.clone());
    spawn(&mut tasks, "root-ca-publisher-refresh", publisher);
    let signer = Arc::new(SecretTokens(registry.clone()));
    let tokens = ServiceAccountTokenController::new(&ctx, signer, root_ca.subscribe());
    spawn(
        &mut tasks,
        "service-account-tokens",
        tokens.run(stop.clone()),
    );

    let scheduler: Arc<dyn Client> = Arc::new(InProcess::user(registry.clone(), SCHEDULER));
    let scheduling = v8s_scheduler::Config::default();
    let (informers, scheduler_synced) = (ctx.informers.clone(), scheduling.synced.subscribe());
    let (sync, mut stopped) = (settings.informer_sync.clone(), stop.clone());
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
    let mut stopped = stop.clone();
    spawn(&mut tasks, "scheduler", async move {
        tokio::select! {
            () = v8s_scheduler::run(scheduler, scheduling) => {}
            _ = stopped.wait_for(|stop| *stop) => {}
        }
    });
    let certificates =
        certificates::config(settings.pki.clone(), settings.api_server_names.clone());
    let (certificates_ctx, stopped) = (ctx.clone(), stop.clone());
    spawn(&mut tasks, "certificates", async move {
        v8s_controllers::certificates::run(&certificates_ctx, certificates, stopped).await;
    });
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
/// and counted, and all loops are stopped and started again as at the start of a term,
/// after a wait that grows while it keeps happening.
///
/// # Errors
/// The settings do not make a working set of controllers, or loops that were told to stop
/// did not: they were cut off, and the process must not go on as if they had left their
/// work in order.
pub async fn run(settings: Settings, mut leading: watch::Receiver<bool>) -> Result<(), Error> {
    let (root_ca, _) = watch::channel(settings.root_ca.clone());
    let mut wait = supervise::RESTART_MIN;
    loop {
        if leading.wait_for(|leading| *leading).await.is_err() {
            return Ok(());
        }
        let (stop, stopped) = watch::channel(false);
        let mut tasks = start(&settings, &root_ca, &stopped)?;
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
    use serde_json::json;

    use super::*;

    /// Whether the default policy allows the certificate controller `verb` for `signer`,
    /// asked as admission asks.
    fn certificate_controller_may(registry: &Registry, verb: &str, signer: &str) -> bool {
        use v8s_apiserver::authz::{Attributes, Authorizer};

        let user = v8s_apiserver::registry::UserInfo {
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
        for unknown in [remote("v1", false, true), remote("v1", true, true)] {
            let discovered = with_remote(vec![local("", "v1", "pods")], &[unknown]);
            assert_eq!(discovered.resources.len(), 1);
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
