//! The control loops of the cluster: the controllers and the scheduler. They run only
//! while this server leads, and keep nothing between terms: all they know is derived from
//! the API again when a term starts.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{error, info, warn};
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

pub struct Settings {
    pub registry: Registry,
    pub resource_metrics: ResourceMetrics,
    pub aggregator: Arc<Aggregator>,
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
        EndpointSliceController::new(&ctx, selectors.clone(), vec![address_type]),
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

    let scheduler: Arc<dyn Client> =
        Arc::new(InProcess::new(registry.clone(), "system:kube-scheduler"));
    let mut stopped = stop.clone();
    spawn(&mut tasks, "scheduler", async move {
        tokio::select! {
            () = v8s_scheduler::run(scheduler, v8s_scheduler::Config::default()) => {}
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
    use super::*;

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
}
