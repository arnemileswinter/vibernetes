//! The cluster's authorities as objects: ClusterTrustBundles from which nodes learn
//! whom to trust in each role, and so learn of an authority that is being replaced.

use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;

use super::Pki;
use crate::registry::{Registry, WriteOptions, system_user};

/// The signer of the bundle that verifies this server, as upstream names it.
pub const SERVER_SIGNER: &str = "kubernetes.io/kube-apiserver-serving";
/// The bundle of the authorities that sign what the API server serves.
pub const SERVER_BUNDLE: &str = "kubernetes.io:kube-apiserver-serving:authorities";
/// The signer of what the nodes serve, as upstream names it.
pub const KUBELET_SIGNER: &str = "kubernetes.io/kubelet-serving";
/// The bundle of the authorities that sign what the nodes serve: what someone who calls
/// kubelets without the API server between verifies them with.
pub const KUBELET_BUNDLE: &str = "kubernetes.io:kubelet-serving:authorities";
pub const CLIENT_SIGNER: &str = "vibernetes.io/kube-apiserver-client";
/// The bundle of the authorities that sign client certificates: what a node verifies
/// the callers of its own endpoint with.
pub const CLIENT_BUNDLE: &str = "vibernetes.io:kube-apiserver-client:authorities";

const USER: &str = "system:apiserver";

static BUNDLES: GroupVersionResource =
    GroupVersionResource::from_static("certificates.k8s.io", "v1", "clustertrustbundles");

async fn publish(
    registry: &Registry,
    name: &str,
    signer: &str,
    bundle: &str,
) -> Result<(), Status> {
    let user = system_user(USER);
    let scope = ResourceScope::all(BUNDLES.clone());
    let target = scope.object(name);
    let options = WriteOptions::default();
    let mut object = match registry.get(&target) {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes).map_err(Status::internal_error)?,
        Err(status) if status.code == 404 => {
            let object = json!({
                "apiVersion": "certificates.k8s.io/v1",
                "kind": "ClusterTrustBundle",
                "metadata": {"name": name},
                "spec": {"signerName": signer, "trustBundle": bundle},
            });
            let body = object.to_string();
            return registry
                .create(&user, &scope, body.as_bytes(), &options)
                .await
                .map(drop);
        }
        Err(status) => return Err(status),
    };
    if object["spec"]["trustBundle"] == bundle {
        return Ok(());
    }
    object["spec"]["trustBundle"] = bundle.into();
    registry
        .update(&user, &target, object.to_string().as_bytes(), &options)
        .await
        .map(drop)
}

/// Makes the bundles say what `pki` trusts, the issuing authority first.
///
/// # Errors
/// When the store refuses the write.
pub async fn reconcile(registry: &Registry, pki: &Pki) -> Result<(), Status> {
    let server = pki.server_ca().trust_pem();
    let kubelet = pki.kubelet_ca().trust_pem();
    let client = pki.client_ca().trust_pem();
    publish(registry, SERVER_BUNDLE, SERVER_SIGNER, &server).await?;
    publish(registry, KUBELET_BUNDLE, KUBELET_SIGNER, &kubelet).await?;
    publish(registry, CLIENT_BUNDLE, CLIENT_SIGNER, &client).await
}
