use v8s_api::status::field::{ErrorList, Path};
use v8s_api::value::Value;

use super::access::{field, remove};
use super::apimachinery::immutable;
use super::{Context, Generation, Strategy};

pub struct PodCertificateRequest;

impl Strategy for PodCertificateRequest {
    fn generation(&self) -> Generation {
        Generation::Fixed
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["spec.signerName", "spec.podName", "spec.nodeName"]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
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
