use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

/// Refuses Services that add `spec.externalIPs`: whoever may write a Service would
/// otherwise decide where the nodes send traffic for an address of their choosing.
pub struct DenyServiceExternalIPs;

fn external_ips(service: &Value) -> Vec<&str> {
    service
        .pointer("/spec/externalIPs")
        .and_then(Value::as_array)
        .map(|ips| ips.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

impl Plugin for DenyServiceExternalIPs {
    fn name(&self) -> &'static str {
        "DenyServiceExternalIPs"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        service: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.is_resource("", "services") || !request.subresource.is_empty() {
            return Ok(());
        }
        let kept = match (request.operation, request.old_object) {
            (Operation::Create, _) => Vec::new(),
            (Operation::Update, Some(old)) => external_ips(old),
            _ => return Ok(()),
        };
        if external_ips(service).iter().all(|ip| kept.contains(ip)) {
            return Ok(());
        }
        Err(request.forbidden(
            service,
            "Use of external IPs is denied by admission control",
        ))
    }
}
