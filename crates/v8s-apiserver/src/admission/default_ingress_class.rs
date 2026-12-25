use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

static INGRESS_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "ingressclasses");
const IS_DEFAULT: [&str; 1] = ["ingressclass.kubernetes.io/is-default-class"];
const CLASS_ANNOTATION: &str = "kubernetes.io/ingress.class";

/// Gives a new ingress without a class the cluster's default one.
pub struct DefaultIngressClass;

impl Plugin for DefaultIngressClass {
    fn name(&self) -> &'static str {
        "DefaultIngressClass"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        ingress: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.operation != Operation::Create
            || !request.is_resource("networking.k8s.io", "ingresses")
            || !request.subresource.is_empty()
        {
            return Ok(());
        }
        let has_class = ingress
            .pointer("/spec/ingressClassName")
            .is_some_and(|class| !class.is_null())
            || ingress
                .pointer("/metadata/annotations")
                .is_some_and(|a| a.get(CLASS_ANNOTATION).is_some());
        if has_class {
            return Ok(());
        }
        let Some(class) = request.default_class(&INGRESS_CLASSES, &IS_DEFAULT)? else {
            return Ok(());
        };
        if let Some(top) = ingress.as_object_mut() {
            let spec = top
                .entry("spec")
                .or_insert_with(|| Value::Object(Default::default()));
            if let Some(spec) = spec.as_object_mut() {
                spec.insert("ingressClassName".to_owned(), class.into());
            }
        }
        Ok(())
    }
}
