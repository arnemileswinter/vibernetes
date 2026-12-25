use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

static STORAGE_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("storage.k8s.io", "v1", "storageclasses");
const IS_DEFAULT: &str = "storageclass.kubernetes.io/is-default-class";

/// Gives a new claim without a storage class the cluster's default one.
pub struct DefaultStorageClass;

impl Plugin for DefaultStorageClass {
    fn name(&self) -> &'static str {
        "DefaultStorageClass"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        claim: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.operation != Operation::Create
            || !request.is_resource("", "persistentvolumeclaims")
            || !request.subresource.is_empty()
        {
            return Ok(());
        }
        let has_class = claim
            .pointer("/spec/storageClassName")
            .is_some_and(|class| !class.is_null());
        if has_class {
            return Ok(());
        }
        let Some(class) = request.default_class(&STORAGE_CLASSES, IS_DEFAULT)? else {
            return Ok(());
        };
        if let Some(top) = claim.as_object_mut() {
            let spec = top
                .entry("spec")
                .or_insert_with(|| Value::Object(Default::default()));
            if let Some(spec) = spec.as_object_mut() {
                spec.insert("storageClassName".to_owned(), class.into());
            }
        }
        Ok(())
    }
}
