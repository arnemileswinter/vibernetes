use v8s_api::status::field::ErrorList;
use v8s_api::value::Value;

use super::webhookconfiguration::{COLUMNS, Rules, cells, set_defaults, validate};
use super::{Column, Context, Strategy};

pub struct ValidatingWebhookConfiguration;

impl Strategy for ValidatingWebhookConfiguration {
    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        cells(object)
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        set_defaults(object, false);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object, false);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object, &Rules::for_create(false))
    }

    fn validate_api_name(&self, name: &str) -> ErrorList {
        super::admissionregistration::validate_api_name(name)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        validate(object, &Rules::for_update(false, object, old))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::super::admissionregistration::GROUP;
    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    #[tokio::test]
    async fn webhooks_are_defaulted_and_validated_on_every_write() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            GROUP,
            "v1",
            "validatingwebhookconfigurations",
        ));
        let user = system_user("test");
        let options = WriteOptions::default();
        let body = json!({
            "metadata": {"name": "config"},
            "webhooks": [{
                "name": "webhook.k8s.io",
                "clientConfig": {"service": {"namespace": "ns", "name": "n"}},
                "sideEffects": "None",
                "admissionReviewVersions": ["v1"],
            }],
        });
        let created = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let mut object: Value = serde_json::from_slice(&created.object).unwrap();
        let webhook = &object["webhooks"][0];
        assert_eq!(webhook["clientConfig"]["service"]["port"], 443);
        assert_eq!(webhook["timeoutSeconds"], 10);
        assert_eq!(webhook["failurePolicy"], "Fail");
        assert_eq!(
            webhook.get("reinvocationPolicy").and_then(Value::as_str),
            None
        );
        assert_eq!(object["metadata"]["generation"], 1);
        assert_eq!(ValidatingWebhookConfiguration.cells(&object), [json!(1)]);

        object["webhooks"][0]["sideEffects"] = "Unknown".into();
        let refused = registry
            .update(
                &user,
                &scope.object("config"),
                object.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap_err();
        assert!(
            refused
                .message
                .contains("webhooks[0].sideEffects: Unsupported value")
        );
    }
}
