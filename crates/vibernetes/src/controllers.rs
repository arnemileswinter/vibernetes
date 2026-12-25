//! The control loops of the cluster: the controllers and the scheduler. They run only
//! while this server leads, and keep nothing between terms: all they know is derived from
//! the API again when a term starts.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{info, warn};
use v8s_api::client::{BoxFuture, Client};
use v8s_api::selector::labels::Selector;
use v8s_api::status::Status;
use v8s_apiserver::aggregator::Aggregator;
use v8s_apiserver::inprocess::InProcess;
use v8s_apiserver::pki::Pki;
use v8s_apiserver::registry::Registry;
use v8s_apiserver::resource_metrics::{ExtensionApis, ResourceMetrics};
use v8s_controllers::cidr::Cidr;
use v8s_controllers::clusterroleaggregation::ClusterRoleAggregationController;
use v8s_controllers::devicetainteviction::DeviceTaintEvictionController;
use v8s_controllers::discovery::{ApiResource, Discovered, Discovery, Verbs};
use v8s_controllers::disruption::BuiltinScaleTargets;
use v8s_controllers::endpoints::EndpointsController;
use v8s_controllers::endpointslice::{AddressType, EndpointSliceController, ServiceSelectors};
use v8s_controllers::endpointslice_mirroring::EndpointSliceMirroringController;
use v8s_controllers::framework::{Context, Reconciler, Shutdown, SystemClock, run_workers};
use v8s_controllers::garbagecollector::GarbageCollector;
use v8s_controllers::hpa::{
    self, AggregatedApi, ContainerMetrics, HorizontalPodAutoscalerController, HpaConfig,
};
use v8s_controllers::kubernetes_service::{KubernetesService, KubernetesServiceConfig};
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
use v8s_controllers::tainteviction::TaintEvictionController;
use v8s_controllers::ttlafterfinished::TtlAfterFinishedController;
use v8s_controllers::workloads;

use crate::certificates;

/// Keys of one controller worked on at a time.
const WORKERS: usize = 5;
/// Prefix lengths of the pod subnet of a node, as upstream.
const NODE_MASK_IPV4: u8 = 24;
const NODE_MASK_IPV6: u8 = 64;
pub const SERVICE_PORT: u16 = 443;
/// The identity the autoscaler reads custom and external metrics as, as upstream.
const HPA_USER: &str = "system:serviceaccount:kube-system:horizontal-pod-autoscaler";

pub struct Settings {
    pub registry: Registry,
    pub resource_metrics: ResourceMetrics,
    pub aggregator: Arc<Aggregator>,
    pub advertise_address: IpAddr,
    pub secure_port: u16,
    /// Set when this server is on its way out of the `kubernetes` Service.
    pub leaving: Arc<AtomicBool>,
    pub service_cidr: Cidr,
    pub cluster_cidr: Cidr,
    /// The certificates clients in the cluster trust the API server by, as PEM.
    pub root_ca: Arc<str>,
    pub pki: Arc<Pki>,
    /// Names and addresses of the API alone; no node gets a serving certificate for one.
    pub api_server_names: Vec<String>,
}

/// The resources the registry serves, in place of a discovery round trip.
struct Served(Registry);

impl Discovery for Served {
    fn preferred_resources(&self) -> Discovered {
        let resources = self.0.catalog().iter().map(|info| ApiResource {
            gvr: info.gvr.clone(),
            kind: info.gvk.kind.clone(),
            namespaced: info.namespaced,
            verbs: Verbs::from_names(info.verbs.iter().copied()),
        });
        Discovered {
            resources: resources.collect(),
            failures: Vec::new(),
        }
    }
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

/// Starts every control loop; they end when `stop` turns true.
fn start(
    settings: &Settings,
    root_ca: &watch::Sender<Arc<str>>,
    stop: &Shutdown,
) -> Result<JoinSet<()>, IpamError> {
    let registry = &settings.registry;
    let client: Arc<dyn Client> = Arc::new(InProcess::new(
        registry.clone(),
        "system:kube-controller-manager",
    ));
    let ctx = Arc::new(Context::new(client.clone(), Arc::new(SystemClock)));
    let discovery: Arc<dyn Discovery> = Arc::new(Served(registry.clone()));
    let selectors = ServiceSelectors::new(&ctx);
    let node_ipam = NodeIpamController::new(
        &ctx,
        &NodeIpamConfig {
            cluster_cidrs: vec![settings.cluster_cidr],
            node_mask_size_ipv4: NODE_MASK_IPV4,
            node_mask_size_ipv6: NODE_MASK_IPV6,
        },
    )?;
    let address_type = if settings.service_cidr.nth(0).is_some_and(|ip| ip.is_ipv6()) {
        AddressType::IPv6
    } else {
        AddressType::IPv4
    };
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
        EndpointSliceController::new(&ctx, selectors.clone(), vec![address_type]),
        EndpointSliceMirroringController::new(&ctx),
        NamespaceController::new(&ctx, discovery.clone()),
        node_ipam,
        quota.clone(),
        root_ca_publisher.clone(),
        ServiceAccountController::new(&ctx),
        ServiceCidrController::new(&ctx),
        TtlAfterFinishedController::new(&ctx),
    ];

    let mut tasks = JoinSet::new();
    let (shared, stopped) = (ctx.clone(), stop.clone());
    tasks.spawn(async move {
        let targets = Arc::new(BuiltinScaleTargets);
        workloads::run(&shared, targets, workloads::DEFAULT_WORKERS, stopped).await;
    });
    let (shared, stopped) = (ctx.clone(), stop.clone());
    tasks.spawn(async move {
        storage::run(&shared, v8s_crypto::digest::sha256, WORKERS, stopped).await;
    });
    for controller in queued {
        tasks.spawn(run_workers(
            ctx.informers.clone(),
            controller,
            WORKERS,
            stop.clone(),
        ));
    }
    let endpoints = EndpointsController::new(&ctx, selectors);
    tasks.spawn(endpoints.run(ctx.informers.clone(), WORKERS, stop.clone()));
    tasks.spawn(GarbageCollector::new(&ctx, discovery).run(stop.clone()));
    tasks.spawn(quota.run(stop.clone()));
    tasks.spawn(PodGcController::new(&ctx, PodGcConfig::default()).run(stop.clone()));
    let lifecycle = NodeLifecycleController::new(&ctx, NodeLifecycleConfig::default());
    tasks.spawn(lifecycle.run(stop.clone()));
    tasks.spawn(TaintEvictionController::new(&ctx).run(stop.clone()));
    tasks.spawn(root_ca_publisher.run(stop.clone()));
    let signer = Arc::new(SecretTokens(registry.clone()));
    let tokens = ServiceAccountTokenController::new(&ctx, signer, root_ca.subscribe());
    tasks.spawn(tokens.run(stop.clone()));
    let kubernetes = KubernetesService::new(
        client,
        KubernetesServiceConfig {
            advertise_address: settings.advertise_address,
            secure_port: settings.secure_port,
            service_cidr: settings.service_cidr,
            service_port: SERVICE_PORT,
        },
    )
    .leaving_with(settings.leaving.clone());
    let stopped = stop.clone();
    tasks.spawn(async move { kubernetes.run(stopped).await });

    let scheduler: Arc<dyn Client> =
        Arc::new(InProcess::new(registry.clone(), "system:kube-scheduler"));
    let mut stopped = stop.clone();
    tasks.spawn(async move {
        tokio::select! {
            () = v8s_scheduler::run(scheduler, v8s_scheduler::Config::default()) => {}
            _ = stopped.wait_for(|stop| *stop) => {}
        }
    });
    let certificates =
        certificates::config(settings.pki.clone(), settings.api_server_names.clone());
    let (certificates_ctx, stopped) = (ctx.clone(), stop.clone());
    tasks.spawn(async move {
        v8s_controllers::certificates::run(&certificates_ctx, certificates, stopped).await;
    });
    let stopped = stop.clone();
    tasks.spawn(async move { ctx.run(stopped).await });
    Ok(tasks)
}

fn report_leading(leading: bool) {
    for name in ["kube-controller-manager", "kube-scheduler"] {
        v8s_controllers::framework::metrics::leading(name, leading);
    }
}

/// Runs the control loops whenever `leading` is true and stops them when it turns false.
/// Returns when the sender of `leading` is gone, after the loops have stopped.
///
/// # Errors
/// The settings do not make a working set of controllers.
pub async fn run(settings: Settings, mut leading: watch::Receiver<bool>) -> Result<(), IpamError> {
    let (root_ca, _) = watch::channel(settings.root_ca.clone());
    loop {
        if leading.wait_for(|leading| *leading).await.is_err() {
            return Ok(());
        }
        let (stop, stopped) = watch::channel(false);
        let mut tasks = start(&settings, &root_ca, &stopped)?;
        info!(loops = tasks.len(), "leading: control loops started");
        report_leading(true);
        // A loop that panics while this server leads would leave part of the cluster
        // unmanaged without anyone noticing: the panic goes on to end the process.
        let lost = loop {
            tokio::select! {
                lost = leading.wait_for(|leading| !*leading) => break lost.is_ok(),
                Some(ended) = tasks.join_next() => {
                    if let Err(error) = ended
                        && error.is_panic()
                    {
                        std::panic::resume_unwind(error.into_panic());
                    }
                }
            }
        };
        report_leading(false);
        let _ = stop.send(true);
        while let Some(ended) = tasks.join_next().await {
            if let Err(error) = ended {
                warn!(%error, "a control loop ended abnormally");
            }
        }
        info!("control loops stopped");
        if !lost {
            return Ok(());
        }
    }
}
