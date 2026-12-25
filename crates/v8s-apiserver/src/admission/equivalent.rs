//! A request as another served form of its resource sees it: `matchPolicy: Equivalent`
//! selects a request by any version of the resource, and what matched is shown the
//! object in the version it named.

use std::sync::Arc;

use v8s_api::status::Status;
use v8s_api::value::Value;

use super::Request;
use crate::registry::{ResourceInfo, Target};

async fn through(info: &ResourceInfo, object: Value, target: Target) -> Result<Value, Status> {
    let Some(conversion) = info.strategy.conversion() else {
        return Ok(object);
    };
    let mut object = object;
    if conversion.local(&mut object, target) {
        return Ok(object);
    }
    conversion
        .remote(vec![object], target)
        .await?
        .pop()
        .ok_or_else(|| Status::internal_error("conversion returned no object"))
}

/// `object` of `from` in the form of `to`, another form of the same resource.
async fn convert(from: &ResourceInfo, to: &ResourceInfo, object: Value) -> Result<Value, Status> {
    if !object.is_object() {
        return Ok(object);
    }
    if let Some(alias) = to
        .strategy
        .alias()
        .filter(|alias| alias.target() == from.gvr)
    {
        return Ok(alias.as_alias(object));
    }
    if let Some(alias) = from
        .strategy
        .alias()
        .filter(|alias| alias.target() == to.gvr)
    {
        return Ok(alias.as_target(object));
    }
    let stored = through(from, object, Target::Storage).await?;
    let mut converted = through(to, stored, Target::Served).await?;
    if let Some(top) = converted.as_object_mut() {
        top.insert("apiVersion".to_owned(), to.gvk.api_version().into());
        top.insert("kind".to_owned(), to.gvk.kind.as_str().into());
    }
    Ok(converted)
}

/// The objects of a request in an equivalent form of its resource.
pub(super) struct View {
    requested: Arc<ResourceInfo>,
    info: Arc<ResourceInfo>,
    /// False for the body of a subresource that is a kind of its own: it has one form.
    converts: bool,
    pub(super) object: Value,
    old_object: Option<Value>,
}

impl View {
    pub(super) async fn of(
        request: &Request<'_>,
        object: &Value,
        info: &Arc<ResourceInfo>,
    ) -> Result<Self, Status> {
        let requested = request.registry.resource(request.resource)?;
        let converts = *request.kind == requested.gvk;
        let (object, old_object) = if converts {
            let old_object = match request.old_object {
                Some(old) => Some(convert(&requested, info, old.clone()).await?),
                None => None,
            };
            (convert(&requested, info, object.clone()).await?, old_object)
        } else {
            (object.clone(), request.old_object.cloned())
        };
        Ok(Self {
            requested,
            info: Arc::clone(info),
            converts,
            object,
            old_object,
        })
    }

    /// The request as addressed to the equivalent form.
    pub(super) fn request<'a>(&'a self, original: &Request<'a>) -> Request<'a> {
        Request {
            registry: original.registry,
            operation: original.operation,
            user: original.user,
            resource: &self.info.gvr,
            kind: if self.converts {
                &self.info.gvk
            } else {
                original.kind
            },
            requested: original.requested,
            subresource: original.subresource,
            namespace: original.namespace,
            name: original.name,
            old_object: self.old_object.as_ref(),
            options: original.options.clone(),
            dry_run: original.dry_run,
        }
    }

    /// An object of the equivalent form, such as a mutated one, in the requested form.
    pub(super) async fn back(&self, object: Value) -> Result<Value, Status> {
        if self.converts {
            convert(&self.info, &self.requested, object).await
        } else {
            Ok(object)
        }
    }
}
