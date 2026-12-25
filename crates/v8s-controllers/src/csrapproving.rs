//! CSR approver: approves the certification requests of joining and rotating kubelets.
//!
//! Client certificates (`kubernetes.io/kube-apiserver-client-kubelet`) are approved when
//! the request has the shape of a kubelet's and a SubjectAccessReview grants the requester
//! `create` on `certificatesigningrequests/selfnodeclient` (a node renewing its own
//! certificate) or `certificatesigningrequests/nodeclient` (a bootstrapper). A bootstrapper
//! whose join token is for certain nodes asks for those only.
//!
//! No request for a node name is approved that the record of node names refuses
//! ([`NodeIdentities`]): one for a name that belongs to another key, is revoked or is a
//! server's. It is denied, and an event says so.
//!
//! Serving certificates (`kubernetes.io/kubelet-serving`) are approved only when all of
//! this holds, and are otherwise left for an administrator:
//!
//! - the requester is the node itself: user `system:node:<name>` in group `system:nodes`,
//!   asking for that same subject;
//! - the request has the shape of a kubelet serving request (server auth, DNS or IP names
//!   only);
//! - every DNS name asked for is a host name in lower case: no wildcard, no address;
//! - every name asked for is the node's name or an address recorded on its Node object;
//! - no name asked for is the name or an address of another Node or one of the API
//!   server's own names, whatever the node's object claims.
//!
//! The client certificate of a node's network identity (`vibernetes.io/node-network-client`)
//! is approved only for the node itself: the requester is user `system:node:<name>` in
//! group `system:nodes` and asks for `system:node-network:<name>` with that same name, in
//! `system:node-networks`, with no other name and for client authentication. A bootstrap
//! token, another node or any other user is never given one.

use std::net::IpAddr;
use std::sync::{Arc, Weak};

use bytes::Bytes;
use k8s_openapi::api::certificates::v1::CertificateSigningRequest;
use serde::Deserialize;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::meta::validation::is_dns1123_subdomain;

use crate::certificates::{
    self, APPROVED, DENIED, KUBE_APISERVER_CLIENT_KUBELET, KUBELET_SERVING, NODE_NAMES_EXTRA,
    NODE_NETWORK_CLIENT, NODE_NETWORK_USER_PREFIX, NODE_USER_PREFIX, NodeIdentities, Pki, Refusal,
    Request, Verdict,
};
use crate::framework::resource::{CERTIFICATE_SIGNING_REQUESTS, NODES, SUBJECT_ACCESS_REVIEWS};
use crate::framework::{Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler};

const NODES_GROUP: &str = "system:nodes";

#[derive(Deserialize, Default)]
struct Node {
    #[serde(default)]
    status: NodeStatus,
}

#[derive(Deserialize, Default)]
struct NodeStatus {
    #[serde(default)]
    addresses: Option<Vec<NodeAddress>>,
}

#[derive(Deserialize)]
struct NodeAddress {
    #[serde(rename = "type")]
    kind: String,
    address: String,
}

/// The address a text spells, one spelling for each address.
fn address(text: &str) -> Option<IpAddr> {
    text.parse().ok().map(|ip: IpAddr| ip.to_canonical())
}

/// Whether two texts name the same host to whoever checks a certificate.
fn same_host(a: &str, b: &str) -> bool {
    let host = |name: &str| name.trim_end_matches('.').to_ascii_lowercase();
    host(a) == host(b) || address(a).is_some_and(|ip| address(b) == Some(ip))
}

/// A node's name and what its object records as its addresses.
struct NodeNames {
    name: String,
    addresses: Vec<NodeAddress>,
}

impl NodeNames {
    fn of(node: &Object) -> Self {
        Self {
            name: node.meta.name.to_string(),
            addresses: node
                .decode::<Node>()
                .unwrap_or_default()
                .status
                .addresses
                .unwrap_or_default(),
        }
    }

    fn has_dns(&self, name: &str) -> bool {
        self.name == name
            || self.addresses.iter().any(|a| {
                matches!(&*a.kind, "Hostname" | "InternalDNS" | "ExternalDNS")
                    && a.address.eq_ignore_ascii_case(name)
            })
    }

    fn has_ip(&self, ip: IpAddr) -> bool {
        self.addresses.iter().any(|a| {
            matches!(&*a.kind, "InternalIP" | "ExternalIP")
                && same_host(&a.address, &ip.to_string())
        })
    }

    /// Whether the node reports the name or address as its own.
    fn reports(&self, name: &str) -> bool {
        self.addresses.iter().any(|a| same_host(&a.address, name))
    }
}

/// What the serving rule says of names: they are host names or addresses, the node's, and
/// nobody else's. What the node `holds` already, in a certificate that is valid, another
/// one does not take from it by reporting it.
fn serving_names_are_the_nodes(
    node_name: &str,
    request: &Request,
    nodes: &[NodeNames],
    holds: &[String],
    reserved: &[String],
) -> Result<(), String> {
    let own = nodes
        .iter()
        .find(|node| node.name == node_name)
        .ok_or_else(|| format!("node {node_name:?} is not registered"))?;
    let requested = request
        .dns_names
        .iter()
        .cloned()
        .chain(request.ip_addresses.iter().map(ToString::to_string));
    for name in &request.dns_names {
        if !is_dns1123_subdomain(name).is_empty() || address(name).is_some() {
            return Err(format!("{name:?} is not a host name in lower case"));
        }
        if !own.has_dns(name) {
            return Err(format!("{name:?} is not a name of node {node_name:?}"));
        }
    }
    for ip in &request.ip_addresses {
        if !own.has_ip(*ip) {
            return Err(format!("{ip} is not an address of node {node_name:?}"));
        }
    }
    for name in requested {
        let held = holds.iter().any(|held| same_host(held, &name));
        if let Some(other) = nodes.iter().find(|node| {
            node.name != node_name
                && (same_host(&node.name, &name) || (!held && node.reports(&name)))
        }) {
            return Err(format!("{name:?} belongs to node {:?}", other.name));
        }
        if reserved.iter().any(|reserved| same_host(reserved, &name)) {
            return Err(format!("{name:?} is a name of the API server"));
        }
    }
    Ok(())
}

/// Whether the requester is a node asking for the network identity of its own name.
fn asks_for_its_own_network_identity(csr: &CertificateSigningRequest, request: &Request) -> bool {
    let node = csr
        .spec
        .username
        .as_deref()
        .and_then(|user| user.strip_prefix(NODE_USER_PREFIX))
        .filter(|node| !node.is_empty());
    let in_group = csr
        .spec
        .groups
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|group| group == NODES_GROUP);
    let asked = request.common_name.strip_prefix(NODE_NETWORK_USER_PREFIX);
    in_group && node.is_some() && node == asked
}

/// The node a serving request is for, if the requester is that node asking for itself.
fn serving_requester<'a>(csr: &'a CertificateSigningRequest, request: &Request) -> Option<&'a str> {
    let username = csr.spec.username.as_deref()?;
    let node = username
        .strip_prefix(NODE_USER_PREFIX)
        .filter(|n| !n.is_empty())?;
    let in_group = csr
        .spec
        .groups
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|group| group == NODES_GROUP);
    (in_group && request.common_name == username).then_some(node)
}

/// Why a join token does not reach to `node`, when it is limited to others.
fn beyond_the_token(csr: &CertificateSigningRequest, node: &str) -> Option<Refusal> {
    let names = csr.spec.extra.as_ref()?.get(NODE_NAMES_EXTRA)?;
    if names.iter().any(|name| name == node) {
        return None;
    }
    let token = csr.spec.username.as_deref().unwrap_or_default();
    Some(Refusal {
        reason: "NodeNameNotAllowed",
        message: format!(
            "the join token of {token} is for {}, not for node {node:?}",
            names.join(", ")
        ),
    })
}

pub struct CsrApprovingController {
    client: Arc<dyn Client>,
    requests: Arc<Informer>,
    nodes: Arc<Informer>,
    pki: Arc<dyn Pki>,
    identities: Arc<dyn NodeIdentities>,
    recorder: EventRecorder,
    /// Names and addresses of the API server, which no node's certificate may carry.
    reserved: Vec<String>,
    queue: WorkQueue<ObjectKey>,
}

impl CsrApprovingController {
    #[must_use]
    pub fn new(
        ctx: &Context,
        pki: Arc<dyn Pki>,
        identities: Arc<dyn NodeIdentities>,
        api_server_names: Vec<String>,
    ) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("certificate-controller"),
            requests: ctx.informers.informer(&CERTIFICATE_SIGNING_REQUESTS),
            nodes: ctx.informers.informer(&NODES),
            pki,
            identities,
            recorder: ctx.recorder("certificate-controller"),
            reserved: api_server_names,
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.requests.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, .. } | Change::Updated { key, .. } = change
            {
                controller.queue.add(key.clone());
            }
        });
        // A serving request may arrive before the node's addresses are recorded.
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.nodes.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, .. } | Change::Updated { key, .. } = change
            {
                let user = format!("{NODE_USER_PREFIX}{}", key.name);
                for request in controller.requests.list() {
                    let pending = request
                        .decode::<CertificateSigningRequest>()
                        .is_ok_and(|csr| {
                            csr.spec.signer_name == KUBELET_SERVING
                                && csr.spec.username.as_deref() == Some(&user)
                                && certificates::conditions(&csr).is_empty()
                        });
                    if pending {
                        controller.queue.add(ObjectKey {
                            namespace: String::new().into(),
                            name: request.meta.name.clone(),
                        });
                    }
                }
            }
        });
        controller
    }

    async fn is_authorized(
        &self,
        csr: &CertificateSigningRequest,
        subresource: &str,
    ) -> Result<bool, Error> {
        let review = json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SubjectAccessReview",
            "spec": {
                "user": csr.spec.username,
                "uid": csr.spec.uid,
                "groups": csr.spec.groups,
                "extra": csr.spec.extra,
                "resourceAttributes": {
                    "group": "certificates.k8s.io",
                    "resource": "certificatesigningrequests",
                    "verb": "create",
                    "subresource": subresource,
                    "version": "*",
                },
            },
        });
        let answer = self
            .client
            .create(
                &ResourceScope::all(SUBJECT_ACCESS_REVIEWS.clone()),
                Bytes::from(review.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        let answer: Value = answer.decode()?;
        Ok(answer["status"]["allowed"] == true)
    }

    async fn approve(&self, cached: &Object, message: &str) -> Result<(), Error> {
        self.decide(cached, APPROVED, "AutoApproved", message).await
    }

    /// Denies a request so that nobody has to look for the reason.
    async fn deny(&self, cached: &Object, refusal: &Refusal) -> Result<(), Error> {
        let Refusal { reason, message } = refusal;
        self.decide(cached, DENIED, reason, message).await?;
        tracing::warn!(csr = %cached.meta.name, reason, detail = message.as_str(), "certificate denied");
        let regarding = Owner {
            resource: &CERTIFICATE_SIGNING_REQUESTS,
            api_version: "certificates.k8s.io/v1",
            kind: "CertificateSigningRequest",
            meta: &cached.meta,
        };
        self.recorder
            .event(&regarding, EventType::Warning, reason, message.as_str());
        Ok(())
    }

    async fn decide(
        &self,
        cached: &Object,
        decision: &str,
        reason: &str,
        message: &str,
    ) -> Result<(), Error> {
        let mut body: Value = cached.decode()?;
        let condition = json!({
            "type": decision, "status": "True", "reason": reason, "message": message,
        });
        match body["status"]["conditions"].as_array_mut() {
            Some(conditions) => conditions.push(condition),
            None => body["status"] = json!({"conditions": [condition]}),
        }
        let target = ResourceRef::cluster(CERTIFICATE_SIGNING_REQUESTS.clone(), &*cached.meta.name)
            .subresource("approval");
        self.client
            .update(
                &target,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        Ok(())
    }

    async fn sync_request(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(cached) = self.requests.get_key(key) else {
            return Ok(());
        };
        let csr: CertificateSigningRequest = cached.decode()?;
        if !certificates::certificate(&csr).is_empty()
            || certificates::has_condition(&csr, APPROVED)
            || certificates::has_condition(&csr, DENIED)
            || !certificates::APPROVED_SIGNERS.contains(&csr.spec.signer_name.as_str())
        {
            return Ok(());
        }
        let name = &key.name;
        let request = self
            .pki
            .inspect(&csr.spec.request.0)
            .map_err(|e| Error::Invalid(format!("unable to parse csr {name:?}: {e}")))?;
        let usages = certificates::usages(&csr);
        let verdict = match certificates::key_request(&csr, &request) {
            Some(key) => self
                .identities
                .check(&key)
                .map_err(|e| Error::Invalid(format!("csr {name:?}: {e}")))?,
            None => Verdict::Unknown,
        };

        if csr.spec.signer_name == KUBE_APISERVER_CLIENT_KUBELET
            && certificates::validate_kubelet_client(&request, usages).is_ok()
        {
            let node = request
                .common_name
                .strip_prefix(NODE_USER_PREFIX)
                .unwrap_or_default();
            if let Some(refusal) = beyond_the_token(&csr, node) {
                return self.deny(&cached, &refusal).await;
            }
            if let Verdict::Refused(refusal) = &verdict {
                return self.deny(&cached, refusal).await;
            }
            let mut tried = Vec::new();
            if csr.spec.username.as_deref() == Some(&request.common_name) {
                tried.push("selfnodeclient");
                if self.is_authorized(&csr, "selfnodeclient").await? {
                    let message = "Auto approving self kubelet client certificate after \
                                   SubjectAccessReview.";
                    return self.approve(&cached, message).await;
                }
            }
            // Of a registered node without a record nothing says whose the name is.
            if verdict == Verdict::Unknown
                && self.nodes.list().iter().any(|n| *n.meta.name == *node)
            {
                let refusal = Refusal {
                    reason: "NodeExists",
                    message: format!(
                        "node {node:?} is registered, and no machine is known to have joined \
                         under its name. To give the name to the machine that asks now, run \
                         `vibernetes node allow {node}` on a server and join again"
                    ),
                };
                return self.deny(&cached, &refusal).await;
            }
            tried.push("nodeclient");
            if self.is_authorized(&csr, "nodeclient").await? {
                let message =
                    "Auto approving kubelet client certificate after SubjectAccessReview.";
                return self.approve(&cached, message).await;
            }
            // Tried again later: the permission may yet be granted.
            return Err(Error::Invalid(format!(
                "recognized csr {name:?} as {tried:?} but subject access review was not approved"
            )));
        }

        if csr.spec.signer_name == NODE_NETWORK_CLIENT
            && certificates::validate_node_network_client(&request, usages).is_ok()
            && asks_for_its_own_network_identity(&csr, &request)
        {
            if let Verdict::Refused(refusal) = &verdict {
                return self.deny(&cached, refusal).await;
            }
            let message = "Auto approving the network client certificate requested by the \
                           node for its own name.";
            return self.approve(&cached, message).await;
        }

        if csr.spec.signer_name == KUBELET_SERVING
            && let Some(node) = serving_requester(&csr, &request)
            && certificates::validate_kubelet_serving(&request, usages).is_ok()
        {
            if let Verdict::Refused(refusal) = &verdict {
                return self.deny(&cached, refusal).await;
            }
            let nodes: Vec<NodeNames> = self.nodes.list().iter().map(NodeNames::of).collect();
            // This server knows its own names, the record those of the others.
            let servers = self.identities.server_names();
            let mut reserved = servers.map_err(|e| Error::Invalid(format!("csr {name:?}: {e}")))?;
            reserved.extend(self.reserved.iter().cloned());
            let holds = self.identities.serves_under(node);
            let holds = holds.map_err(|e| Error::Invalid(format!("csr {name:?}: {e}")))?;
            return match serving_names_are_the_nodes(node, &request, &nodes, &holds, &reserved) {
                Ok(()) => {
                    let message = "Auto approving kubelet serving certificate requested by the \
                                   node for its own name and addresses.";
                    self.approve(&cached, message).await
                }
                // Left pending; a change of the Node brings the request back.
                Err(reason) => {
                    tracing::debug!(csr = %name, reason, "not approved automatically");
                    Ok(())
                }
            };
        }
        Ok(())
    }
}

impl Reconciler for CsrApprovingController {
    fn name(&self) -> &'static str {
        "csrapproving"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.requests]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_request(key))
    }
}

#[cfg(test)]
mod tests;
