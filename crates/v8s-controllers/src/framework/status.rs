use bytes::Bytes;
use serde::Serialize;
use serde_json::Value;
use v8s_api::client::{Client, Object, WriteOptions};
use v8s_api::ident::GroupVersionResource;

use super::Error;
use super::refmanager::object_ref;

/// Replaces the status of `object` through its status subresource. The write carries the
/// object's resource version and fails with a conflict if the object changed since.
///
/// # Errors
/// The API's refusal.
pub async fn update_status(
    client: &dyn Client,
    resource: &GroupVersionResource,
    object: &Object,
    status: &impl Serialize,
) -> Result<Object, Error> {
    let mut body: Value = object.decode()?;
    body["status"] = serde_json::to_value(status)?;
    let target = object_ref(resource, &object.meta).subresource("status");
    Ok(client
        .update(
            &target,
            Bytes::from(body.to_string()),
            &WriteOptions::default(),
        )
        .await?)
}

/// The pod template of a workload object, as JSON so that nothing of it is lost on the way
/// into a pod.
///
/// # Errors
/// When the object is not JSON.
pub fn pod_template(object: &Object) -> Result<Value, Error> {
    let mut value: Value = object.decode()?;
    Ok(value
        .pointer_mut("/spec/template")
        .map(Value::take)
        .unwrap_or_default())
}
