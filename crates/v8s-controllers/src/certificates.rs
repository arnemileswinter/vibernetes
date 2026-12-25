//! What the certificate controllers share: the seam to the cluster's PKI, what a
//! certification request asks for, and the rules of the built-in signers.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::certificates::v1::{
    CertificateSigningRequest, CertificateSigningRequestCondition,
};
use k8s_openapi::jiff::Timestamp;
use tokio::task::JoinSet;

use crate::bootstrap_token_cleaner::BootstrapTokenCleaner;
use crate::csrapproving::CsrApprovingController;
use crate::csrcleaner::CsrCleanerController;
use crate::csrsigning::CsrSigningController;
use crate::framework::{Context, Reconciler, Shutdown, run_workers};
use crate::podcertificaterequest_cleaner::PodCertificateRequestCleaner;

pub const KUBE_APISERVER_CLIENT: &str = "kubernetes.io/kube-apiserver-client";
pub const KUBE_APISERVER_CLIENT_KUBELET: &str = "kubernetes.io/kube-apiserver-client-kubelet";
pub const KUBELET_SERVING: &str = "kubernetes.io/kubelet-serving";
pub const LEGACY_UNKNOWN: &str = "kubernetes.io/legacy-unknown";
/// Signs the client certificate of a node's network identity, `system:node-network:<node>`
/// in `system:node-networks`: what the service proxy and the pod network of that node
/// read the cluster with.
pub const NODE_NETWORK_CLIENT: &str = "vibernetes.io/node-network-client";

/// The signers whose requests the approver decides. The role of the certificate
/// controller must allow `approve` for each.
pub const APPROVED_SIGNERS: [&str; 3] = [
    KUBE_APISERVER_CLIENT_KUBELET,
    KUBELET_SERVING,
    NODE_NETWORK_CLIENT,
];
/// The signers the signing controller issues for. The role of the certificate controller
/// must allow `sign` for each.
pub const SIGNED_SIGNERS: [&str; 5] = [
    KUBE_APISERVER_CLIENT,
    KUBE_APISERVER_CLIENT_KUBELET,
    KUBELET_SERVING,
    LEGACY_UNKNOWN,
    NODE_NETWORK_CLIENT,
];

pub(crate) const APPROVED: &str = "Approved";
pub(crate) const DENIED: &str = "Denied";
pub(crate) const FAILED: &str = "Failed";

const NODE_ORGANIZATION: &str = "system:nodes";
pub(crate) const NODE_USER_PREFIX: &str = "system:node:";
const NODE_NETWORK_ORGANIZATION: &str = "system:node-networks";
pub(crate) const NODE_NETWORK_USER_PREFIX: &str = "system:node-network:";

/// The content of a PKCS#10 certification request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    pub common_name: String,
    pub organizations: Vec<String>,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    pub email_addresses: Vec<String>,
    pub uris: Vec<String>,
}

/// The cluster's PKI as the certificate controllers use it. The server provides it; the
/// controllers hold no key and parse no certificate themselves.
pub trait Pki: Send + Sync {
    /// Reads a PEM `CERTIFICATE REQUEST` and verifies that the holder of its key made it.
    ///
    /// # Errors
    /// Why the request cannot be used.
    fn inspect(&self, request: &[u8]) -> Result<Request, String>;

    /// Issues the certificate a request asks for with the authority of `signer_name`:
    /// subject, key and names as requested, `usages` in the names of the certificates API,
    /// valid for `ttl` from `now` and never beyond the authority. Returns it as PEM.
    ///
    /// # Errors
    /// Why nothing was issued.
    fn sign(
        &self,
        signer_name: &str,
        request: &[u8],
        usages: &[String],
        ttl: Duration,
        now: Timestamp,
    ) -> Result<Vec<u8>, String>;

    /// When the first certificate of a PEM document expires; `None` if it cannot be read.
    fn expiry(&self, certificate: &[u8]) -> Option<Timestamp>;
}

/// What the server tells the certificate controllers.
pub struct Config {
    pub pki: Arc<dyn Pki>,
    /// Lifetime of certificates whose request names none or a longer one.
    pub longest_lifetime: Duration,
    /// Names and addresses of the API server; no node gets a serving certificate for one.
    pub api_server_names: Vec<String>,
}

/// Runs approver, signer and the cleaners until shutdown, beside [`Context::run`].
pub async fn run(ctx: &Context, config: Config, shutdown: Shutdown) {
    let controllers: [Arc<dyn Reconciler>; 3] = [
        CsrApprovingController::new(ctx, config.pki.clone(), config.api_server_names),
        CsrSigningController::new(ctx, config.pki.clone(), config.longest_lifetime),
        BootstrapTokenCleaner::new(ctx),
    ];
    let cleaner = CsrCleanerController::new(ctx, config.pki);
    let pod_requests = PodCertificateRequestCleaner::new(ctx);
    let mut tasks = JoinSet::new();
    for controller in controllers {
        tasks.spawn(run_workers(
            ctx.informers.clone(),
            controller,
            1,
            shutdown.clone(),
        ));
    }
    let stopped = shutdown.clone();
    tasks.spawn(async move { cleaner.run(stopped).await });
    tasks.spawn(async move { pod_requests.run(shutdown).await });
    while tasks.join_next().await.is_some() {}
}

pub(crate) fn conditions(csr: &CertificateSigningRequest) -> &[CertificateSigningRequestCondition] {
    csr.status
        .as_ref()
        .and_then(|status| status.conditions.as_deref())
        .unwrap_or_default()
}

pub(crate) fn has_condition(csr: &CertificateSigningRequest, kind: &str) -> bool {
    conditions(csr)
        .iter()
        .any(|condition| condition.type_ == kind)
}

pub(crate) fn has_true_condition(csr: &CertificateSigningRequest, kind: &str) -> bool {
    conditions(csr)
        .iter()
        .any(|condition| condition.type_ == kind && condition.status == "True")
}

/// Approved and not denied.
pub(crate) fn is_approved(csr: &CertificateSigningRequest) -> bool {
    has_condition(csr, APPROVED) && !has_condition(csr, DENIED)
}

pub(crate) fn certificate(csr: &CertificateSigningRequest) -> &[u8] {
    csr.status
        .as_ref()
        .and_then(|status| status.certificate.as_ref())
        .map_or(&[], |certificate| &certificate.0)
}

pub(crate) fn usages(csr: &CertificateSigningRequest) -> &[String] {
    csr.spec.usages.as_deref().unwrap_or_default()
}

fn usages_are(usages: &[String], with_rsa: &[&str], without_rsa: &[&str]) -> Result<(), String> {
    let usages: BTreeSet<&str> = usages.iter().map(String::as_str).collect();
    let is = |names: &[&str]| usages == names.iter().copied().collect::<BTreeSet<&str>>();
    if is(with_rsa) || is(without_rsa) {
        Ok(())
    } else {
        let mut wanted = with_rsa.to_vec();
        wanted.sort_unstable();
        Err(format!("usages did not match {wanted:?}"))
    }
}

fn is_node_subject(request: &Request) -> Result<(), String> {
    if request.organizations != [NODE_ORGANIZATION] {
        return Err("subject organization is not system:nodes".to_owned());
    }
    Ok(())
}

fn has_node_common_name(request: &Request) -> Result<(), String> {
    if !request.common_name.starts_with(NODE_USER_PREFIX) {
        return Err("subject common name does not begin with system:node:".to_owned());
    }
    Ok(())
}

/// The shape of a kubelet's request for its client certificate.
pub(crate) fn validate_kubelet_client(request: &Request, usages: &[String]) -> Result<(), String> {
    is_node_subject(request)?;
    if !request.dns_names.is_empty() {
        return Err("DNS subjectAltNames are not allowed".to_owned());
    }
    if !request.email_addresses.is_empty() {
        return Err("Email subjectAltNames are not allowed".to_owned());
    }
    if !request.ip_addresses.is_empty() {
        return Err("IP subjectAltNames are not allowed".to_owned());
    }
    if !request.uris.is_empty() {
        return Err("URI subjectAltNames are not allowed".to_owned());
    }
    has_node_common_name(request)?;
    usages_are(
        usages,
        &["digital signature", "key encipherment", "client auth"],
        &["digital signature", "client auth"],
    )
}

/// The shape of a request for the client certificate of a node's network identity:
/// exactly that subject, no other name, client authentication.
pub(crate) fn validate_node_network_client(
    request: &Request,
    usages: &[String],
) -> Result<(), String> {
    if request.organizations != [NODE_NETWORK_ORGANIZATION] {
        return Err(format!(
            "subject organization is not {NODE_NETWORK_ORGANIZATION}"
        ));
    }
    let node = request
        .common_name
        .strip_prefix(NODE_NETWORK_USER_PREFIX)
        .unwrap_or_default();
    if node.is_empty() {
        return Err(format!(
            "subject common name does not begin with {NODE_NETWORK_USER_PREFIX}"
        ));
    }
    let names = request.dns_names.len()
        + request.ip_addresses.len()
        + request.email_addresses.len()
        + request.uris.len();
    if names != 0 {
        return Err("subjectAltNames are not allowed".to_owned());
    }
    usages_are(
        usages,
        &["digital signature", "key encipherment", "client auth"],
        &["digital signature", "client auth"],
    )
}

/// The shape of a kubelet's request for its serving certificate.
pub(crate) fn validate_kubelet_serving(request: &Request, usages: &[String]) -> Result<(), String> {
    is_node_subject(request)?;
    if request.dns_names.is_empty() && request.ip_addresses.is_empty() {
        return Err("DNS or IP subjectAltName is required".to_owned());
    }
    if !request.email_addresses.is_empty() {
        return Err("Email subjectAltNames are not allowed".to_owned());
    }
    if !request.uris.is_empty() {
        return Err("URI subjectAltNames are not allowed".to_owned());
    }
    usages_are(
        usages,
        &["digital signature", "key encipherment", "server auth"],
        &["digital signature", "server auth"],
    )?;
    has_node_common_name(request)
}

/// A stand-in PKI for tests: a "request" is the JSON of a [`Request`], a certificate is
/// text naming what was signed and when it expires.
#[cfg(test)]
pub(crate) mod testing {
    use k8s_openapi::jiff::SignedDuration;
    use serde_json::{Value, json};

    use super::*;

    pub(crate) fn request_pem(request: &Request) -> Vec<u8> {
        json!({
            "cn": request.common_name, "o": request.organizations, "dns": request.dns_names,
            "ip": request.ip_addresses, "email": request.email_addresses, "uri": request.uris,
        })
        .to_string()
        .into_bytes()
    }

    pub(crate) fn node_request(name: &str) -> Request {
        Request {
            common_name: format!("system:node:{name}"),
            organizations: vec!["system:nodes".to_owned()],
            ..Request::default()
        }
    }

    /// A CertificateSigningRequest as the API serves it.
    pub(crate) fn csr(
        name: &str,
        signer_name: &str,
        username: &str,
        groups: &[&str],
        request: &Request,
        usages: &[&str],
    ) -> Value {
        json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "CertificateSigningRequest",
            "metadata": {"name": name},
            "spec": {
                "request": k8s_openapi::ByteString(request_pem(request)),
                "signerName": signer_name,
                "username": username,
                "groups": groups,
                "usages": usages,
            },
        })
    }

    pub(crate) const CLIENT_USAGES: &[&str] = &["digital signature", "client auth"];
    pub(crate) const SERVING_USAGES: &[&str] = &["digital signature", "server auth"];

    pub(crate) struct FakePki;

    impl Pki for FakePki {
        fn inspect(&self, request: &[u8]) -> Result<Request, String> {
            let value: Value = serde_json::from_slice(request).map_err(|e| e.to_string())?;
            let strings = |key: &str| -> Vec<String> {
                serde_json::from_value(value[key].clone()).unwrap_or_default()
            };
            Ok(Request {
                common_name: value["cn"].as_str().unwrap_or_default().to_owned(),
                organizations: strings("o"),
                dns_names: strings("dns"),
                ip_addresses: serde_json::from_value(value["ip"].clone()).unwrap_or_default(),
                email_addresses: strings("email"),
                uris: strings("uri"),
            })
        }

        fn sign(
            &self,
            signer_name: &str,
            request: &[u8],
            usages: &[String],
            ttl: Duration,
            now: Timestamp,
        ) -> Result<Vec<u8>, String> {
            let request = self.inspect(request)?;
            let expires = now + SignedDuration::try_from(ttl).map_err(|e| e.to_string())?;
            Ok(json!({
                "signer": signer_name, "cn": request.common_name, "usages": usages,
                "ttl": ttl.as_secs(), "expires": expires.to_string(),
            })
            .to_string()
            .into_bytes())
        }

        fn expiry(&self, certificate: &[u8]) -> Option<Timestamp> {
            let value: Value = serde_json::from_slice(certificate).ok()?;
            value["expires"].as_str()?.parse().ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::node_request;
    use super::*;

    type Change = fn(&mut Request);

    fn usages(names: &[&str]) -> Vec<String> {
        names.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn kubelet_client_requests() {
        let good = node_request("n1");
        let client = usages(&["client auth", "digital signature", "key encipherment"]);
        assert_eq!(validate_kubelet_client(&good, &client), Ok(()));
        assert_eq!(
            validate_kubelet_client(&good, &usages(&["digital signature", "client auth"])),
            Ok(())
        );
        let cases: [(&str, Change); 7] = [
            ("organization", |r| r.organizations.clear()),
            ("organization", |r| {
                r.organizations.push("system:masters".to_owned());
            }),
            ("DNS", |r| r.dns_names.push("a".to_owned())),
            ("Email", |r| r.email_addresses.push("a@b".to_owned())),
            ("IP", |r| r.ip_addresses.push([10, 0, 0, 1].into())),
            ("URI", |r| r.uris.push("a:b".to_owned())),
            ("common name", |r| {
                r.common_name = "system:nodes:n1".to_owned();
            }),
        ];
        for (expected, change) in cases {
            let mut request = good.clone();
            change(&mut request);
            let error = validate_kubelet_client(&request, &client).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
        for bad in [
            &["client auth"][..],
            &[
                "digital signature",
                "key encipherment",
                "client auth",
                "server auth",
            ],
            &["digital signature", "server auth"],
            &[],
        ] {
            let error = validate_kubelet_client(&good, &usages(bad)).unwrap_err();
            assert_eq!(
                error,
                r#"usages did not match ["client auth", "digital signature", "key encipherment"]"#
            );
        }
    }

    #[test]
    fn kubelet_serving_requests() {
        let mut good = node_request("n1");
        good.dns_names.push("n1".to_owned());
        let serving = usages(&["server auth", "digital signature", "key encipherment"]);
        assert_eq!(validate_kubelet_serving(&good, &serving), Ok(()));
        assert_eq!(
            validate_kubelet_serving(&good, &usages(&["digital signature", "server auth"])),
            Ok(())
        );
        let mut by_address = node_request("n1");
        by_address.ip_addresses.push([10, 0, 0, 1].into());
        assert_eq!(validate_kubelet_serving(&by_address, &serving), Ok(()));

        let cases: [(&str, Change); 5] = [
            ("organization", |r| r.organizations.clear()),
            ("required", |r| r.dns_names.clear()),
            ("Email", |r| r.email_addresses.push("a@b".to_owned())),
            ("URI", |r| r.uris.push("a:b".to_owned())),
            ("common name", |r| r.common_name = "n1".to_owned()),
        ];
        for (expected, change) in cases {
            let mut request = good.clone();
            change(&mut request);
            let error = validate_kubelet_serving(&request, &serving).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
        let client = usages(&["digital signature", "client auth"]);
        assert!(validate_kubelet_serving(&good, &client).is_err());
    }
}
