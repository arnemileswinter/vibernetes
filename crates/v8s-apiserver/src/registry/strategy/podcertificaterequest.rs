use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::CertificateDer;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::time::Time;
use v8s_api::value::Value;
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertificateInfo, certifies};
use v8s_crypto::csr::{CertificateRequest, CsrError};
use v8s_crypto::key::PublicKey;

use super::access::{default_to, existing_mut, field, int, list, remove, string};
use super::apimachinery::{dns1123_subdomain, immutable};
use super::signername::{self, is_kubernetes_signer};
use super::x509::{self, CERTIFICATE};
use super::{Context, Generation, Strategy, conditions};
use crate::admission::allowed_for_signer;

const DEFAULT_MAX_EXPIRATION_SECONDS: i64 = 86400;

pub struct PodCertificateRequest;

fn set_defaults(object: &mut Value) {
    if let Some(spec) = existing_mut(object, "spec") {
        default_to(spec, "maxExpirationSeconds", DEFAULT_MAX_EXPIRATION_SECONDS);
    }
}

const MAX_UID_LENGTH: usize = 128;
const MIN_MAX_EXPIRATION_SECONDS: i64 = 3600;
const KUBERNETES_MAX_MAX_EXPIRATION_SECONDS: i64 = 86400;
const MAX_MAX_EXPIRATION_SECONDS: i64 = 91 * 86400;
/// The most bytes of a public key, a proof of possession and a PKCS#10 request.
const MAX_KEY_MATERIAL_SIZE: usize = 10 * 1024;
const MAX_CERTIFICATE_CHAIN_SIZE: usize = 100 * 1024;
const TERMINAL: [&str; 3] = ["Issued", "Denied", "Failed"];
/// How far `status.notBefore` may be from this server's clock, in seconds.
const NOT_BEFORE_SKEW: i64 = 300;
/// How far `status.beginRefreshAt` stays from either end of the lifetime, in seconds.
const REFRESH_MARGIN: i64 = 600;

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn status(object: &Value) -> &Value {
    object.get("status").unwrap_or(&Value::Null)
}

fn spec_path(key: &str) -> Path {
    Path::new("spec").child(key)
}

fn status_path(key: &str) -> Path {
    Path::new("status").child(key)
}

/// The bytes of a field that holds base64; none if it is absent, empty or not base64.
fn bytes(spec: &Value, key: &str) -> Option<Vec<u8>> {
    STANDARD
        .decode(string(spec, key))
        .ok()
        .filter(|decoded| !decoded.is_empty())
}

fn validate_uid(spec: &Value, key: &str) -> ErrorList {
    let (uid, path) = (string(spec, key), spec_path(key));
    let mut errors = ErrorList::new();
    if uid.is_empty() {
        errors.push(Error::invalid(&path, uid, "must not be empty"));
    }
    if uid.len() > MAX_UID_LENGTH {
        errors.push(Error::too_long(&path, MAX_UID_LENGTH));
    }
    errors
}

fn validate_stub_request(request: &[u8]) -> ErrorList {
    let path = spec_path("stubPKCS10Request");
    if request.len() > MAX_KEY_MATERIAL_SIZE {
        return Error::too_long(&path, MAX_KEY_MATERIAL_SIZE).into();
    }
    let invalid = |shown: BadValue, detail: &str| -> ErrorList {
        Error::invalid(&path, shown, detail).into()
    };
    match CertificateRequest::from_der(request) {
        Ok(request) if request.public_key().key_type() == KeyType::Rsa2048 => invalid(
            "2048-bit modulus".into(),
            "RSA keys must have modulus size 3072 or 4096",
        ),
        // A key of a kind `v8s-crypto` does not verify with is left to the signer to judge.
        Ok(_) | Err(CsrError::Unsupported) => ErrorList::new(),
        Err(CsrError::Malformed) => invalid(BadValue::Omitted, "must be a valid PKCS#10 CSR"),
        Err(CsrError::BadSignature) => invalid(BadValue::Omitted, "invalid signature"),
    }
}

/// The form older node agents use: the public key, and the pod's UID signed with it.
fn validate_public_key(spec: &Value, key: &[u8], proof: &[u8]) -> ErrorList {
    let key_path = spec_path("pkixPublicKey");
    let proof_path = spec_path("proofOfPossession");
    if key.len() > MAX_KEY_MATERIAL_SIZE {
        return Error::too_long(&key_path, MAX_KEY_MATERIAL_SIZE).into();
    }
    if proof.len() > MAX_KEY_MATERIAL_SIZE {
        return Error::too_long(&proof_path, MAX_KEY_MATERIAL_SIZE).into();
    }
    let Ok(public_key) = PublicKey::from_spki(key) else {
        let shown = string(spec, "pkixPublicKey");
        let detail = "must be a valid PKIX-serialized public key";
        return Error::invalid(&key_path, shown, detail).into();
    };
    // The proof is over SHA-256 of the UID whatever the key; only for these two key
    // types is that also the digest the key verifies with.
    let verifiable = matches!(public_key.key_type(), KeyType::Ed25519 | KeyType::EcdsaP256);
    if verifiable && public_key.verify(string(spec, "podUID").as_bytes(), proof) {
        return ErrorList::new();
    }
    let detail = "could not verify proof-of-possession signature";
    Error::invalid(&proof_path, BadValue::Omitted, detail).into()
}

fn validate(object: &Value) -> ErrorList {
    let spec = spec(object);
    let signer = string(spec, "signerName");
    let mut errors = signername::validate(&spec_path("signerName"), signer);
    for key in ["podName", "serviceAccountName", "nodeName"] {
        errors.append(dns1123_subdomain(string(spec, key), &spec_path(key)));
    }
    for key in ["podUID", "serviceAccountUID", "nodeUID"] {
        errors.append(validate_uid(spec, key));
    }

    let lifetime_path = spec_path("maxExpirationSeconds");
    let Some(lifetime) = int(spec, "maxExpirationSeconds") else {
        errors.push(Error::required(&lifetime_path, "must be set"));
        return errors;
    };
    let longest = if is_kubernetes_signer(signer) {
        KUBERNETES_MAX_MAX_EXPIRATION_SECONDS
    } else {
        MAX_MAX_EXPIRATION_SECONDS
    };
    if !(MIN_MAX_EXPIRATION_SECONDS..=longest).contains(&lifetime) {
        let detail = format!("must be in the range [{MIN_MAX_EXPIRATION_SECONDS}, {longest}]");
        errors.push(Error::invalid(&lifetime_path, lifetime, detail));
    }

    let request = bytes(spec, "stubPKCS10Request");
    let key = bytes(spec, "pkixPublicKey");
    let proof = bytes(spec, "proofOfPossession");
    match (request, key, proof) {
        (Some(request), None, None) => errors.append(validate_stub_request(&request)),
        (None, Some(key), Some(proof)) => errors.append(validate_public_key(spec, &key, &proof)),
        _ => errors.push(Error::invalid(
            &Path::new("spec"),
            BadValue::Omitted,
            "exactly one of (stubPKCS10Request) or (pkixPublicKey, proofOfPossession) must be set",
        )),
    }
    errors
}

/// Whether the request has reached the terminal condition `kind`.
fn is(object: &Value, kind: &str) -> bool {
    conditions::is_true(list(status(object), "conditions"), kind)
}

fn is_terminal(object: &Value) -> bool {
    TERMINAL.into_iter().any(|kind| is(object, kind))
}

fn validate_conditions(object: &Value) -> ErrorList {
    let path = status_path("conditions");
    let items = list(status(object), "conditions");
    let mut errors = ErrorList::new();
    let mut known = 0;
    for (i, condition) in items.iter().enumerate() {
        let kind = string(condition, "type");
        let kind_path = path.index(i).child("type");
        if !TERMINAL.contains(&kind) {
            errors.push(Error::not_supported(&kind_path, kind, &TERMINAL));
            continue;
        }
        known += 1;
        if known > 1 {
            let detail = "There may be at most one condition with type \"Issued\", \"Denied\", or \
                          \"Failed\"";
            errors.push(Error::invalid(&kind_path, kind, detail));
        }
        let value = string(condition, "status");
        if value != "True" {
            let value_path = path.index(i).child("status");
            errors.push(Error::not_supported(&value_path, value, &["True"]));
        }
    }
    errors.append(conditions::validate(items, &path));
    errors
}

/// The time a status field holds, in seconds.
fn time(object: &Value, key: &str) -> Option<i64> {
    string(status(object), key)
        .parse::<Time>()
        .ok()
        .map(Time::unix)
}

/// The public key the certificate is to be issued to; none if it is of a kind
/// `v8s-crypto` does not read.
fn requested_key(spec: &Value) -> Result<Option<PublicKey>, Error> {
    if let Some(request) = bytes(spec, "stubPKCS10Request") {
        return match CertificateRequest::from_der(&request) {
            Ok(request) => Ok(Some(request.public_key().clone())),
            Err(CsrError::Unsupported) => Ok(None),
            Err(_) => {
                let path = spec_path("stubPKCS10Request");
                let detail = "must be a valid PKCS#10 CSR";
                Err(Error::invalid(&path, BadValue::Omitted, detail))
            }
        };
    }
    let key = bytes(spec, "pkixPublicKey").unwrap_or_default();
    PublicKey::from_spki(&key).map(Some).map_err(|_| {
        let path = spec_path("pkixPublicKey");
        let detail = "must be a valid PKIX-serialized public key";
        Error::invalid(&path, BadValue::Omitted, detail)
    })
}

/// The times of the status against the leaf certificate and the lifetime asked for.
fn validate_validity(
    object: &Value,
    old: &Value,
    certificate: &CertificateInfo,
    now: Time,
) -> Result<(), ErrorList> {
    let chain_path = status_path("certificateChain");
    let (not_before_path, not_after_path) = (status_path("notBefore"), status_path("notAfter"));
    let refresh_path = status_path("beginRefreshAt");
    let not_before = time(object, "notBefore");
    let not_after = time(object, "notAfter");
    let refresh = time(object, "beginRefreshAt");
    let (Some(not_before), Some(not_after), Some(refresh)) = (not_before, not_after, refresh)
    else {
        let mut errors = ErrorList::new();
        let consistent = "must be present and consistent with the issued certificate";
        if not_before.is_none() {
            errors.push(Error::required(&not_before_path, consistent));
        }
        if not_after.is_none() {
            errors.push(Error::required(&not_after_path, consistent));
        }
        if refresh.is_none() {
            let detail = "must be present and in the range [notbefore+10min, notafter-10min]";
            errors.push(Error::required(&refresh_path, detail));
        }
        return Err(errors);
    };
    let shown = |key: &str| string(status(object), key);
    if not_before != certificate.not_before {
        let detail = "must be set to the NotBefore time encoded in the leaf certificate";
        return Err(Error::invalid(&not_before_path, shown("notBefore"), detail).into());
    }
    if (not_before - now.unix()).abs() >= NOT_BEFORE_SKEW {
        let detail = "must be set to within 5 minutes of kube-apiserver's current time";
        return Err(Error::invalid(&not_before_path, shown("notBefore"), detail).into());
    }
    if not_after != certificate.not_after {
        let detail = "must be set to the NotAfter time encoded in the leaf certificate";
        return Err(Error::invalid(&not_after_path, shown("notAfter"), detail).into());
    }
    let lifetime = certificate.not_after - certificate.not_before;
    if lifetime < MIN_MAX_EXPIRATION_SECONDS {
        let shown = format!("{lifetime}s");
        let detail = "leaf certificate lifetime must be >= 1 hour";
        return Err(Error::invalid(&chain_path, shown, detail).into());
    }
    let longest = int(spec(old), "maxExpirationSeconds").unwrap_or(DEFAULT_MAX_EXPIRATION_SECONDS);
    if lifetime > longest {
        let shown = format!("{lifetime}s");
        let detail =
            format!("leaf certificate lifetime must be <= spec.maxExpirationSeconds ({longest})");
        return Err(Error::invalid(&chain_path, shown, detail).into());
    }
    if refresh < not_before + REFRESH_MARGIN {
        let detail = "must be at least 10 minutes after status.notBefore";
        return Err(Error::invalid(&refresh_path, shown("beginRefreshAt"), detail).into());
    }
    if refresh > not_after - REFRESH_MARGIN {
        let detail = "must be at least 10 minutes before status.notAfter";
        return Err(Error::invalid(&refresh_path, shown("beginRefreshAt"), detail).into());
    }
    Ok(())
}

/// What holds for the status of a request that is being issued. The first violation
/// ends the check, as upstream.
fn validate_issued(object: &Value, old: &Value, now: Time) -> Result<(), ErrorList> {
    let chain_path = status_path("certificateChain");
    let chain = string(status(object), "certificateChain");
    let wrong = |detail: &str| ErrorList::from(Error::invalid(&chain_path, chain, detail));
    if chain.len() > MAX_CERTIFICATE_CHAIN_SIZE {
        return Err(Error::too_long(&chain_path, MAX_CERTIFICATE_CHAIN_SIZE).into());
    }
    let Some((leaf, mut rest)) = x509::decode(chain) else {
        return Err(wrong(
            "issued certificate chain must contain at least one certificate",
        ));
    };
    if leaf.kind != CERTIFICATE {
        return Err(wrong(
            "issued certificate chain must consist entirely of CERTIFICATE PEM blocks",
        ));
    }
    let Some(certificate) = x509::certificate(&leaf.der) else {
        return Err(wrong("leaf certificate does not parse as valid X.509"));
    };
    let key = requested_key(spec(old))?;
    let issued_to = CertificateDer::from(leaf.der.as_slice());
    if key.is_some_and(|key| !certifies(&issued_to, &key)) {
        return Err(wrong(
            "leaf certificate was not issued to the requested public key",
        ));
    }

    validate_validity(object, old, &certificate, now)?;

    while let Some((block, after)) = x509::decode(rest) {
        if block.kind != CERTIFICATE {
            return Err(wrong(
                "issued certificate chain must consist entirely of CERTFICATE PEM blocks",
            ));
        }
        if x509::certificate(&block.der).is_none() {
            return Err(wrong(
                "intermediate certificate does not parse as valid X.509",
            ));
        }
        rest = after;
    }
    Ok(())
}

/// The status without the fields that hold nothing, which is how two of them compare.
fn held(object: &Value) -> Vec<(&String, &Value)> {
    let fields = status(object).as_object();
    let held = fields
        .into_iter()
        .flatten()
        .filter(|(_, value)| match value {
            Value::Null => false,
            Value::String(text) => !text.is_empty(),
            Value::Array(items) => !items.is_empty(),
            _ => true,
        });
    let mut held: Vec<_> = held.collect();
    held.sort_by_key(|(key, _)| *key);
    held
}

fn validate_status(object: &Value, old: &Value, now: Time) -> ErrorList {
    let errors = validate_conditions(object);
    if !errors.is_empty() {
        return errors;
    }
    let path = Path::new("status");
    let frozen = |detail: &str| -> ErrorList {
        if held(object) == held(old) {
            ErrorList::new()
        } else {
            Error::invalid(&path, BadValue::Omitted, detail).into()
        }
    };
    if is_terminal(old) {
        return frozen("immutable after PodCertificateRequest is issued, denied, or failed");
    }
    if is(object, "Denied") || is(object, "Failed") {
        if held(object).iter().all(|(key, _)| *key == "conditions") {
            return ErrorList::new();
        }
        let detail = "non-condition status fields must be empty when denying or failing the \
                      PodCertificateRequest";
        return Error::invalid(&path, BadValue::Omitted, detail).into();
    }
    if is(object, "Issued") {
        return validate_issued(object, old, now).err().unwrap_or_default();
    }
    frozen("status is immutable unless transitioning to \"Issued\", \"Denied\", or \"Failed\"")
}

impl Strategy for PodCertificateRequest {
    fn generation(&self) -> Generation {
        Generation::Fixed
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["spec.signerName", "spec.podName", "spec.nodeName"]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        set_defaults(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            let mut errors = validate_status(object, old, ctx.now);
            let signer = string(spec(old), "signerName");
            let signs = held(object) != held(old);
            if errors.is_empty()
                && signs
                && !allowed_for_signer(&ctx.registry.authorizer(), ctx.user, "sign", signer)
            {
                let detail = format!(
                    "User {:?} is not permitted to \"sign\" for signer {signer:?}",
                    ctx.user.name
                );
                errors.push(Error::forbidden(&spec_path("signerName"), detail));
            }
            return errors;
        }
        immutable(
            field(object, "spec"),
            field(old, "spec"),
            &Path::new("spec"),
        )
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_request_without_a_lifetime_asks_for_a_day() {
        let mut unset = json!({"spec": {"signerName": "example.com/signer"}});
        set_defaults(&mut unset);
        assert_eq!(unset["spec"]["maxExpirationSeconds"], 86400);

        let mut null = json!({"spec": {"maxExpirationSeconds": null}});
        set_defaults(&mut null);
        assert_eq!(null["spec"]["maxExpirationSeconds"], 86400);

        let mut hour = json!({"spec": {"maxExpirationSeconds": 3600}});
        set_defaults(&mut hour);
        assert_eq!(hour["spec"]["maxExpirationSeconds"], 3600);
    }

    fn request() -> Value {
        let key = v8s_crypto::csr::generate(v8s_crypto::alg::RequestKeyType::Ed25519).unwrap();
        json!({"spec": {
            "signerName": "example.com/signer",
            "podName": "pod", "podUID": "pod-uid",
            "serviceAccountName": "default", "serviceAccountUID": "account-uid",
            "nodeName": "node", "nodeUID": "node-uid",
            "maxExpirationSeconds": 86400,
            "stubPKCS10Request": STANDARD.encode(&key.request),
        }})
    }

    fn condition(kind: &str) -> Value {
        json!({
            "type": kind, "status": "True", "reason": kind, "message": "",
            "lastTransitionTime": "2026-01-01T00:00:00Z",
        })
    }

    fn messages(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_request_as_the_node_agent_writes_it_is_valid() {
        assert_eq!(messages(&validate(&request())), Vec::<String>::new());
    }

    #[test]
    fn the_lifetime_asked_for_is_bounded_by_the_kind_of_signer() {
        let mut request = request();
        request["spec"]["maxExpirationSeconds"] = json!(60);
        assert_eq!(
            messages(&validate(&request)),
            ["spec.maxExpirationSeconds: Invalid value: 60: must be in the range [3600, 7862400]"]
        );
        request["spec"]["signerName"] = json!("kubernetes.io/kube-apiserver-client-pod");
        request["spec"]["maxExpirationSeconds"] = json!(86401);
        assert_eq!(
            messages(&validate(&request)),
            ["spec.maxExpirationSeconds: Invalid value: 86401: must be in the range [3600, 86400]"]
        );
    }

    #[test]
    fn a_request_names_its_key_in_exactly_one_form() {
        let mut none = request();
        none["spec"]["stubPKCS10Request"] = Value::Null;
        assert_eq!(validate(&none).len(), 1);
        let mut garbage = request();
        garbage["spec"]["stubPKCS10Request"] = json!(STANDARD.encode(b"not a request"));
        assert_eq!(
            messages(&validate(&garbage)),
            ["spec.stubPKCS10Request: Invalid value: must be a valid PKCS#10 CSR"]
        );
    }

    #[test]
    fn the_uids_are_required() {
        let mut request = request();
        request["spec"]["podUID"] = json!("");
        assert_eq!(
            messages(&validate(&request)),
            ["spec.podUID: Invalid value: \"\": must not be empty"]
        );
    }

    #[test]
    fn a_denial_carries_nothing_but_its_condition() {
        let old = request();
        let mut denied = request();
        denied["status"] = json!({"conditions": [condition("Denied")]});
        let now = Time::from_unix(0);
        assert_eq!(
            messages(&validate_status(&denied, &old, now)),
            Vec::<String>::new()
        );

        let mut with_chain = denied.clone();
        with_chain["status"]["certificateChain"] = json!("chain");
        assert_eq!(validate_status(&with_chain, &old, now).len(), 1);
        // Once denied, the status stays as it is.
        assert_eq!(validate_status(&old, &denied, now).len(), 1);
        assert!(validate_status(&denied, &denied, now).is_empty());
    }

    #[test]
    fn a_status_names_only_the_terminal_conditions() {
        let old = request();
        let mut pending = request();
        pending["status"] = json!({"conditions": [condition("Pending")]});
        assert_eq!(validate_status(&pending, &old, Time::from_unix(0)).len(), 1);
    }

    #[test]
    fn an_issued_request_needs_a_certificate() {
        let old = request();
        let mut issued = request();
        issued["status"] = json!({"conditions": [condition("Issued")]});
        assert_eq!(
            messages(&validate_status(&issued, &old, Time::from_unix(0))),
            [
                "status.certificateChain: Invalid value: \"\": issued certificate chain must \
              contain at least one certificate"
            ]
        );
    }
}
