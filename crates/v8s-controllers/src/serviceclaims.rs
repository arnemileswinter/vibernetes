//! Has the claims on cluster IPs and node ports compared with what the Services hold, at
//! start and from then on regularly, and records an Event for whatever was wrong.

use std::sync::{Arc, Weak};
use std::time::Duration;

use v8s_api::client::BoxFuture;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::ident::GroupVersionResource;
use v8s_api::meta::ObjectMeta;
use v8s_api::status::Status;

use crate::framework::{Context, Error, EventRecorder, EventType, Owner, Reconciler};
use crate::servicecidr::IP_ADDRESSES;

static SERVICE: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");
static IP_ADDRESS: GroupVersionResource = IP_ADDRESSES;

const CLUSTER_IPS: &str = "ipallocator-repair-controller";
const NODE_PORTS: &str = "portallocator-repair-controller";
const INTERVAL: Duration = Duration::from_secs(3 * 60);
/// How soon a pass follows a claim that was changed or deleted. Every Service that goes
/// away deletes one, so those of this time share a pass.
const AFTER_CHANGE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    ClusterIp,
    NodePort,
}

/// Something that was wrong with a claim.
#[derive(Debug, Clone)]
pub struct Finding {
    pub claim: Claim,
    /// The Service or, in no namespace, the `IPAddress` that is told so.
    pub object: ObjectMeta,
    pub reason: &'static str,
    pub message: String,
}

/// Implemented by the server, which alone can change a claim and be sure of what it holds.
pub trait ServiceClaims: Send + Sync {
    /// Repairs what can be repaired and says what was wrong.
    fn repair(&self) -> BoxFuture<'_, Result<Vec<Finding>, Status>>;
}

pub struct ServiceClaimsController {
    claims: Arc<dyn ServiceClaims>,
    cluster_ips: EventRecorder,
    node_ports: EventRecorder,
    /// Holds the one key there is, which stands for all claims.
    queue: WorkQueue<ObjectKey>,
}

fn all() -> ObjectKey {
    ObjectKey::new("", "all")
}

impl ServiceClaimsController {
    #[must_use]
    pub fn new(ctx: &Context, claims: Arc<dyn ServiceClaims>) -> Arc<Self> {
        let ip_addresses = ctx.informers.informer(&IP_ADDRESS);
        let controller = Arc::new(Self {
            claims,
            cluster_ips: ctx.recorder(CLUSTER_IPS),
            node_ports: ctx.recorder(NODE_PORTS),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        ip_addresses.on_change(move |change| {
            if let (Change::Updated { .. } | Change::Deleted { .. }, Some(controller)) =
                (change, weak.upgrade())
            {
                controller.queue.add_after(all(), AFTER_CHANGE);
            }
        });
        controller.queue.add(all());
        controller
    }

    async fn pass(&self) -> Result<(), Error> {
        for found in self.claims.repair().await? {
            let (resource, api_version, kind) = if found.object.namespace.is_empty() {
                (&IP_ADDRESS, "networking.k8s.io/v1", "IPAddress")
            } else {
                (&SERVICE, "v1", "Service")
            };
            let regarding = Owner {
                resource,
                api_version,
                kind,
                meta: &found.object,
            };
            let events = match found.claim {
                Claim::ClusterIp => &self.cluster_ips,
                Claim::NodePort => &self.node_ports,
            };
            events.event(&regarding, EventType::Warning, found.reason, found.message);
        }
        self.queue.add_after(all(), INTERVAL);
        Ok(())
    }
}

impl Reconciler for ServiceClaimsController {
    fn name(&self) -> &'static str {
        CLUSTER_IPS
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn sync<'a>(&'a self, _: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.pass())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::json;
    use v8s_api::meta::validation::name_is_dns_subdomain;

    use super::*;
    use crate::framework::testing::Harness;

    #[derive(Default)]
    struct Scripted {
        passes: Mutex<usize>,
        findings: Mutex<Vec<Finding>>,
    }

    impl Scripted {
        fn passes(&self) -> usize {
            *self.passes.lock().unwrap()
        }
    }

    impl ServiceClaims for Scripted {
        fn repair(&self) -> BoxFuture<'_, Result<Vec<Finding>, Status>> {
            *self.passes.lock().unwrap() += 1;
            let findings = std::mem::take(&mut *self.findings.lock().unwrap());
            Box::pin(std::future::ready(Ok(findings)))
        }
    }

    fn finding(claim: Claim, namespace: &str, name: &str, reason: &'static str) -> Finding {
        Finding {
            claim,
            object: ObjectMeta {
                namespace: namespace.into(),
                name: name.into(),
                ..ObjectMeta::default()
            },
            reason,
            message: "wrong".to_owned(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn passes_run_at_start_regularly_and_after_a_claim_is_gone() {
        let mut harness = Harness::new();
        let claims = Arc::new(Scripted::default());
        let address = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IPAddress",
            "metadata": {"name": "10.0.0.9"},
        });
        harness.create(&IP_ADDRESS, "", &address).await;
        let controller = ServiceClaimsController::new(&harness.ctx, claims.clone());
        harness.start(controller);
        harness.settle().await;
        assert_eq!(claims.passes(), 1);
        harness.advance(INTERVAL).await;
        assert_eq!(claims.passes(), 2);
        harness.delete(&IP_ADDRESS, "", "10.0.0.9").await;
        harness.settle().await;
        assert_eq!(claims.passes(), 2);
        harness.advance(AFTER_CHANGE).await;
        assert_eq!(claims.passes(), 3);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn findings_are_told_on_the_object_they_are_about() {
        let mut harness = Harness::new();
        let claims = Arc::new(Scripted::default());
        *claims.findings.lock().unwrap() = vec![
            finding(
                Claim::ClusterIp,
                "",
                "2001:db8::10",
                "IPAddressNotAllocated",
            ),
            finding(Claim::ClusterIp, "ns", "web", "ClusterIPNotAllocated"),
            finding(Claim::NodePort, "ns", "web", "PortNotAllocated"),
        ];
        let controller = ServiceClaimsController::new(&harness.ctx, claims);
        harness.start(controller);
        harness.settle().await;
        let events: Vec<serde_json::Value> = harness
            .list_as(&crate::framework::resource::EVENTS, "")
            .await;
        for event in &events {
            let name = event["metadata"]["name"].as_str().unwrap();
            assert!(name_is_dns_subdomain(name, false).is_empty(), "{name}");
        }
        let mut seen: Vec<[&str; 4]> = events
            .iter()
            .map(|event| {
                [
                    &event["reason"],
                    &event["type"],
                    &event["involvedObject"]["kind"],
                    &event["source"]["component"],
                ]
                .map(|field| field.as_str().unwrap_or_default())
            })
            .collect();
        seen.sort_unstable();
        assert_eq!(
            seen,
            [
                ["ClusterIPNotAllocated", "Warning", "Service", CLUSTER_IPS],
                ["IPAddressNotAllocated", "Warning", "IPAddress", CLUSTER_IPS],
                ["PortNotAllocated", "Warning", "Service", NODE_PORTS],
            ]
        );
        harness.stop().await;
    }
}
