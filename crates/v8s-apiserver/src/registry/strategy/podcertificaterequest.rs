use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::CertificateDer;
use v8s_api::meta::validation::is_qualified_name;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::time::Time;
use v8s_api::value::Value;
use v8s_crypto::alg::RequestKeyType;
use v8s_crypto::cert::{CertificateInfo, subject_names};
use v8s_crypto::csr::{KeyRefusal, RequestedKey, StubRequestError};

use super::access::{default_to, existing_mut, field, int, list, remove, string, string_map};
use super::apimachinery::{dns1123_subdomain, immutable};
use super::signername::{self, is_kubernetes_signer};
use super::x509::{self, CERTIFICATE};
use super::{Column, Context, Generation, NAME_COLUMN, Strategy, conditions};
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
const MAX_ANNOTATIONS_SIZE: usize = 256 * 1024;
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

/// The value and the detail a refused key is reported with. `stub` says whether the key
/// came in a certification request, which may hold more kinds of key.
fn refusal(refused: KeyRefusal, stub: bool, shown: &str) -> (BadValue, &'static str) {
    match refused {
        KeyRefusal::Malformed if stub => (BadValue::Omitted, "must be a valid PKCS#10 CSR"),
        KeyRefusal::Malformed => (shown.into(), "must be a valid PKIX-serialized public key"),
        KeyRefusal::Curve if stub => (
            "curve".into(),
            "elliptic public keys must use curve P256, P384, or P521",
        ),
        KeyRefusal::Curve => (
            "curve".into(),
            "elliptic public keys must use curve P256 or P384",
        ),
        KeyRefusal::RsaModulus(bits) => (
            format!("{bits}-bit modulus").into(),
            "RSA keys must have modulus size 3072 or 4096",
        ),
        KeyRefusal::UnknownType if stub => (
            BadValue::Omitted,
            "unknown public key type; supported types are Ed25519, ECDSA, RSA, and ML-DSA",
        ),
        KeyRefusal::UnknownType => (
            shown.into(),
            "unknown public key type; supported types are Ed25519, ECDSA, and RSA",
        ),
    }
}

fn validate_stub_request(request: &[u8]) -> ErrorList {
    let path = spec_path("stubPKCS10Request");
    if request.len() > MAX_KEY_MATERIAL_SIZE {
        return Error::too_long(&path, MAX_KEY_MATERIAL_SIZE).into();
    }
    let (shown, detail) = match RequestedKey::from_stub_request(request) {
        Ok(_) => return ErrorList::new(),
        Err(StubRequestError::Malformed) => (BadValue::Omitted, "must be a valid PKCS#10 CSR"),
        Err(StubRequestError::BadSignature) => (BadValue::Omitted, "invalid signature"),
        Err(StubRequestError::Key(refused)) => refusal(refused, true, ""),
    };
    Error::invalid(&path, shown, detail).into()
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
    let shown = string(spec, "pkixPublicKey");
    let public_key = match RequestedKey::from_spki(key) {
        // This form predates ML-DSA keys, which prove possession by a request only.
        Ok(public_key) if is_ml_dsa(public_key.key_type()) => {
            let (shown, detail) = refusal(KeyRefusal::UnknownType, false, shown);
            return Error::invalid(&key_path, shown, detail).into();
        }
        Ok(public_key) => public_key,
        Err(refused) => {
            let (shown, detail) = refusal(refused, false, shown);
            return Error::invalid(&key_path, shown, detail).into();
        }
    };
    if public_key.signed(string(spec, "podUID").as_bytes(), proof) {
        return ErrorList::new();
    }
    let detail = "could not verify proof-of-possession signature";
    Error::invalid(&proof_path, BadValue::Omitted, detail).into()
}

fn is_ml_dsa(key_type: RequestKeyType) -> bool {
    matches!(
        key_type,
        RequestKeyType::MlDsa44 | RequestKeyType::MlDsa65 | RequestKeyType::MlDsa87
    )
}

/// The annotations the node agent passes on from the pod: keys with a domain prefix,
/// compared without regard to case, within the size any annotations may have.
fn validate_user_annotations(spec: &Value) -> ErrorList {
    let path = spec_path("unverifiedUserAnnotations");
    let mut errors = ErrorList::new();
    let mut size = 0;
    for (key, value) in string_map(spec, "unverifiedUserAnnotations") {
        size += key.len() + value.len();
        let key = key.to_lowercase();
        if key.is_empty() {
            errors.push(Error::required(&path, ""));
            continue;
        }
        let malformed = is_qualified_name(&key);
        if malformed.is_empty() && key.split('/').count() != 2 {
            let detail = "must be a domain-prefixed key (such as \"acme.io/foo\")";
            errors.push(Error::invalid(&path, key.as_str(), detail));
        }
        for detail in malformed {
            errors.push(Error::invalid(&path, key.as_str(), detail));
        }
    }
    if size > MAX_ANNOTATIONS_SIZE {
        errors.push(Error::too_long(&path, MAX_ANNOTATIONS_SIZE));
    }
    errors
}

fn validate(object: &Value) -> ErrorList {
    let spec = spec(object);
    let signer = string(spec, "signerName");
    let mut errors = signername::validate(&spec_path("signerName"), signer);
    errors.append(validate_user_annotations(spec));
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

/// The public key the certificate is to be issued to.
fn requested_key(spec: &Value) -> Result<RequestedKey, Error> {
    if let Some(request) = bytes(spec, "stubPKCS10Request") {
        return RequestedKey::from_stub_request(&request).map_err(|_| {
            let path = spec_path("stubPKCS10Request");
            Error::invalid(&path, BadValue::Omitted, "must be a valid PKCS#10 CSR")
        });
    }
    let key = bytes(spec, "pkixPublicKey").unwrap_or_default();
    RequestedKey::from_spki(&key).map_err(|_| {
        let path = spec_path("pkixPublicKey");
        let detail = "must be a valid PKIX-serialized public key";
        Error::invalid(&path, BadValue::Omitted, detail)
    })
}

/// Whether `address` is a mailbox as RFC 5322 writes it: `local@domain`, alone or in
/// angle brackets after a display name.
fn is_mail_address(address: &str) -> bool {
    let address = address.trim();
    let mailbox = match address.strip_suffix('>') {
        Some(rest) => rest.rsplit_once('<').map(|(_, mailbox)| mailbox),
        None => Some(address),
    };
    let Some((local, domain)) = mailbox.and_then(|mailbox| mailbox.rsplit_once('@')) else {
        return false;
    };
    let atom = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c);
    let dot_atom = |text: &str| {
        text.split('.')
            .all(|part| !part.is_empty() && part.chars().all(|c| atom(c) || !c.is_ascii()))
    };
    let quoted = local.len() >= 2 && local.starts_with('"') && local.ends_with('"');
    let literal = domain.starts_with('[') && domain.ends_with(']');
    (dot_atom(local) || quoted) && (dot_atom(domain) || literal)
}

/// What the names of the leaf certificate must not be; none if they cannot be read.
fn validate_leaf_names(leaf: &CertificateDer<'_>, path: &Path) -> Option<ErrorList> {
    let names = subject_names(leaf).ok()?;
    let mut errors = ErrorList::new();
    let mut wrong = |name: &str, detail: &str| errors.push(Error::invalid(path, name, detail));
    for name in &names.dns_names {
        if name.is_empty() {
            wrong(name, "leaf certificate should not contain empty DNSName");
        }
        if name.contains("..") {
            wrong(name, "leaf certificate's DNSName should not contain '..'");
        }
        if name.starts_with('.') || name.ends_with('.') {
            let detail = "leaf certificate's DNSName should not start or end with '.'";
            wrong(name, detail);
        }
    }
    for address in &names.email_addresses {
        if !is_mail_address(address) {
            let detail = "leaf certificate should not contain invalid EmailAddress";
            wrong(address, detail);
        }
    }
    Some(errors)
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
    let issued_to = CertificateDer::from(leaf.der.as_slice());
    let Some(mut errors) = validate_leaf_names(&issued_to, &chain_path) else {
        return Err(wrong("leaf certificate does not parse as valid X.509"));
    };
    // The names are reported together with the first violation found after them.
    let mut remaining = || -> Result<(), ErrorList> {
        if !requested_key(spec(old))?.certified_by(&issued_to) {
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
    };
    if let Err(more) = remaining() {
        errors.append(more);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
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
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 7] = [
            NAME_COLUMN,
            Column::new(
                "PodName",
                "string",
                "podName is the name of the pod into which the certificate will be mounted.",
            ),
            Column::new(
                "ServiceAccountName",
                "string",
                "serviceAccountName is the name of the service account the pod is running as.",
            ),
            Column::new(
                "NodeName",
                "string",
                "nodeName is the name of the node the pod is assigned to.",
            ),
            Column::new(
                "SignerName",
                "string",
                "signerName indicates the requested signer.",
            ),
            Column::new(
                "State",
                "string",
                "Is the request Pending, Issued, Denied, or Failed?",
            ),
            Column::new(
                "UnverifiedUserAnnotations",
                "string",
                "unverifiedUserAnnotations allow pod authors to pass additional information to \
                 the signer implementation.  Kubernetes does not restrict or validate this \
                 metadata in any way.",
            ),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let spec = object.get("spec").unwrap_or(&Value::Null);
        let status = object.get("status").unwrap_or(&Value::Null);
        let state = list(status, "conditions")
            .iter()
            .map(|condition| string(condition, "type"))
            .rfind(|kind| ["Issued", "Denied", "Failed"].contains(kind))
            .unwrap_or("Pending");
        let mut annotations: Vec<_> = string_map(spec, "unverifiedUserAnnotations")
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        annotations.sort_unstable();
        let annotations = match &*annotations {
            [] => "<none>".to_owned(),
            all => all.join(","),
        };
        vec![
            string(spec, "podName").into(),
            string(spec, "serviceAccountName").into(),
            string(spec, "nodeName").into(),
            string(spec, "signerName").into(),
            state.into(),
            annotations.into(),
        ]
    }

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

    #[test]
    fn every_key_a_workload_may_ask_for_proves_its_possession() {
        use v8s_crypto::alg::RequestKeyType;
        for key_type in [
            RequestKeyType::EcdsaP256,
            RequestKeyType::EcdsaP384,
            RequestKeyType::EcdsaP521,
            RequestKeyType::MlDsa44,
            RequestKeyType::MlDsa65,
            RequestKeyType::MlDsa87,
        ] {
            let key = v8s_crypto::csr::generate(key_type).unwrap();
            let mut request = request();
            request["spec"]["stubPKCS10Request"] = json!(STANDARD.encode(&key.request));
            assert_eq!(
                messages(&validate(&request)),
                Vec::<String>::new(),
                "{key_type}"
            );

            let mut forged = key.request.clone();
            let last = forged.len() - 1;
            forged[last] ^= 1;
            request["spec"]["stubPKCS10Request"] = json!(STANDARD.encode(&forged));
            assert_eq!(
                messages(&validate(&request)),
                ["spec.stubPKCS10Request: Invalid value: invalid signature"],
                "{key_type}"
            );
        }
    }

    #[test]
    fn a_bare_public_key_needs_a_proof_that_verifies() {
        use v8s_crypto::alg::KeyType;
        use v8s_crypto::key::PrivateKey;

        let private = PrivateKey::generate(KeyType::Ed25519).unwrap();
        let mut request = request();
        request["spec"]["stubPKCS10Request"] = Value::Null;
        request["spec"]["pkixPublicKey"] = json!(STANDARD.encode(private.public_key().spki()));
        request["spec"]["proofOfPossession"] =
            json!(STANDARD.encode(private.sign(b"pod-uid").unwrap()));
        assert_eq!(messages(&validate(&request)), Vec::<String>::new());

        request["spec"]["proofOfPossession"] =
            json!(STANDARD.encode(private.sign(b"another-uid").unwrap()));
        assert_eq!(
            messages(&validate(&request)),
            [
                "spec.proofOfPossession: Invalid value: could not verify proof-of-possession \
                 signature"
            ]
        );

        let small = PrivateKey::generate(KeyType::Rsa2048).unwrap();
        request["spec"]["pkixPublicKey"] = json!(STANDARD.encode(small.public_key().spki()));
        assert_eq!(
            messages(&validate(&request)),
            [
                "spec.pkixPublicKey: Invalid value: \"2048-bit modulus\": RSA keys must have \
                 modulus size 3072 or 4096"
            ]
        );
    }

    #[test]
    fn user_annotations_take_keys_with_a_domain_prefix() {
        let mut request = request();
        request["spec"]["unverifiedUserAnnotations"] = json!({"Example.com/Purpose": "mesh"});
        assert_eq!(messages(&validate(&request)), Vec::<String>::new());

        request["spec"]["unverifiedUserAnnotations"] = json!({"purpose": "mesh"});
        assert_eq!(
            messages(&validate(&request)),
            [
                "spec.unverifiedUserAnnotations: Invalid value: \"purpose\": must be a \
                 domain-prefixed key (such as \"acme.io/foo\")"
            ]
        );

        let huge = "x".repeat(MAX_ANNOTATIONS_SIZE);
        request["spec"]["unverifiedUserAnnotations"] = json!({"example.com/purpose": huge});
        assert_eq!(validate(&request).len(), 1);
    }

    #[test]
    fn a_mailbox_has_a_local_part_and_a_domain() {
        for valid in [
            "a@example.com",
            "Ann <ann.b@example.com>",
            "\"a b\"@example.com",
        ] {
            assert!(is_mail_address(valid), "{valid}");
        }
        for invalid in [
            "",
            "example.com",
            "a@",
            "@example.com",
            "a..b@example.com",
            "a b@c",
        ] {
            assert!(!is_mail_address(invalid), "{invalid}");
        }
    }

    mod signing {
        use serde_json::json;
        use v8s_api::ident::{GroupVersionResource, ResourceScope};
        use v8s_api::status::Status;

        use super::{Value, condition, request};
        use crate::registry::{Registry, UserInfo, WriteOptions, system_user};

        static REQUESTS: GroupVersionResource = GroupVersionResource::from_static(
            "certificates.k8s.io",
            "v1",
            "podcertificaterequests",
        );
        static CLUSTER_ROLES: GroupVersionResource =
            GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", "clusterroles");
        static BINDINGS: GroupVersionResource = GroupVersionResource::from_static(
            "rbac.authorization.k8s.io",
            "v1",
            "clusterrolebindings",
        );
        const SIGNER_A: &str = "a.example.com/signer";
        const SIGNER_B: &str = "b.example.com/signer";
        const CONTROLLER_A: &str = "system:serviceaccount:signers:signer-a";

        async fn create(registry: &Registry, scope: ResourceScope, body: Value) -> Value {
            let root = system_user("test");
            let body = body.to_string();
            let written = registry
                .create(&root, &scope, body.as_bytes(), &WriteOptions::default())
                .await
                .unwrap();
            serde_json::from_slice(&written.object).unwrap()
        }

        /// A registry in which signer A's controller may sign for signer A only, and one
        /// request addressed to each signer.
        async fn fixture() -> (Registry, Value, Value) {
            let config = Registry::store_config(v8s_store::Config::default());
            let store = v8s_store::Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
            let registry = Registry::new(store);
            registry.bootstrap().await.unwrap();
            let role = json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": "signer-a"},
                "rules": [
                    {"apiGroups": ["certificates.k8s.io"], "resources": ["signers"],
                     "resourceNames": [SIGNER_A], "verbs": ["sign"]},
                    {"apiGroups": ["certificates.k8s.io"],
                     "resources": ["podcertificaterequests/status"], "verbs": ["update"]},
                ],
            });
            let binding = json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBinding",
                "metadata": {"name": "signer-a"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                            "name": "signer-a"},
                "subjects": [{"kind": "ServiceAccount", "namespace": "signers",
                              "name": "signer-a"}],
            });
            create(&registry, ResourceScope::all(CLUSTER_ROLES.clone()), role).await;
            create(&registry, ResourceScope::all(BINDINGS.clone()), binding).await;
            let scope = ResourceScope::namespaced(REQUESTS.clone(), "default");
            let addressed_to = |name: &str, signer: &str| {
                let mut body = request();
                body["apiVersion"] = json!("certificates.k8s.io/v1");
                body["kind"] = json!("PodCertificateRequest");
                body["metadata"] = json!({"name": name});
                body["spec"]["signerName"] = json!(signer);
                body
            };
            let for_a = create(&registry, scope.clone(), addressed_to("for-a", SIGNER_A)).await;
            let for_b = create(&registry, scope, addressed_to("for-b", SIGNER_B)).await;
            (registry, for_a, for_b)
        }

        async fn deny(
            registry: &Registry,
            user: &UserInfo,
            mut request: Value,
        ) -> Result<(), Status> {
            request["status"] = json!({"conditions": [condition("Denied")]});
            let name = request["metadata"]["name"].as_str().unwrap().to_owned();
            let target = ResourceScope::namespaced(REQUESTS.clone(), "default")
                .object(name)
                .subresource("status");
            let body = request.to_string();
            registry
                .update(user, &target, body.as_bytes(), &WriteOptions::default())
                .await
                .map(|_| ())
        }

        #[tokio::test]
        async fn a_signer_decides_only_the_requests_addressed_to_it() {
            let (registry, for_a, for_b) = fixture().await;
            let controller = UserInfo {
                name: CONTROLLER_A.to_owned(),
                groups: vec![
                    "system:serviceaccounts".to_owned(),
                    "system:authenticated".to_owned(),
                ],
                ..UserInfo::default()
            };
            let refused = deny(&registry, &controller, for_b.clone())
                .await
                .unwrap_err();
            assert!(refused.is_invalid(), "{refused:?}");
            let expected = format!(
                "spec.signerName: Forbidden: User {CONTROLLER_A:?} is not permitted to \
                 \"sign\" for signer {SIGNER_B:?}"
            );
            assert!(refused.message.contains(&expected), "{refused:?}");

            deny(&registry, &controller, for_a).await.unwrap();
            // A write that changes nothing of the status needs no signer.
            let mut untouched = for_b.clone();
            untouched["metadata"]["labels"] = json!({"seen": "yes"});
            let name = "for-b";
            let target = ResourceScope::namespaced(REQUESTS.clone(), "default")
                .object(name)
                .subresource("status");
            let body = untouched.to_string();
            let written = registry
                .update(
                    &controller,
                    &target,
                    body.as_bytes(),
                    &WriteOptions::default(),
                )
                .await;
            assert!(written.is_ok(), "{written:?}");
        }
    }
}
