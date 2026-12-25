use v8s_api::status::field::{ErrorList, Path};
use v8s_api::value::Value;

use super::access::{default_to, existing_mut, field, remove};
use super::apimachinery::immutable;
use super::{Context, Generation, Strategy};

const DEFAULT_MAX_EXPIRATION_SECONDS: i64 = 86400;

pub struct PodCertificateRequest;

fn set_defaults(object: &mut Value) {
    if let Some(spec) = existing_mut(object, "spec") {
        default_to(spec, "maxExpirationSeconds", DEFAULT_MAX_EXPIRATION_SECONDS);
    }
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

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            return ErrorList::new();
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
}
